// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::convert::TryFrom;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt};
use netlink_packet_core::{
    DefaultNla, Emitable, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL,
    NLM_F_REQUEST,
};
use netlink_packet_route::tc::{
    TcAction, TcActionAttribute, TcActionGeneric, TcActionOption, TcActionType, TcAttribute,
    TcFilterU32Option, TcHandle, TcMessage, TcU32Key, TcU32Selector, TcU32SelectorFlags,
};
use netlink_packet_route::RouteNetlinkMessage;
use rtnetlink::Handle;
use scopeguard::defer;

use super::{NetworkModel, NetworkModelType};
use crate::network::NetworkPair;

const QDISC_ADD_ATTEMPTS: u64 = 5; // Number of attempts when adding an ingress qdisc
const QDISC_ADD_BACKOFF_MS: u64 = 10; // Base delay for the linear backoff between qdisc add retries on EBUSY

// From linux/tc_act/tc_skbedit.h; netlink-packet-route doesn't cover skbedit.
const TCA_SKBEDIT_PARMS: u16 = 2;
const TCA_SKBEDIT_QUEUE_MAPPING: u16 = 4;
const TCA_SKBEDIT_FLAGS: u16 = 9;
const TCA_SKBEDIT_QUEUE_MAPPING_MAX: u16 = 10;
const SKBEDIT_F_TXQ_SKBHASH: u64 = 0x40;

const SPREAD_PRIORITY: u16 = 1;

/// The hook on a device where Kata attaches its filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterHook {
    /// Packets the device receives.
    Ingress,
    /// Packets the device receives and packets it sends.
    IngressAndEgress,
}

/// One model per NetworkPair, so the flags below are this pair's history:
/// whether an attach of this pair added the ingress qdisc on its TAP and
/// virt device. A retried attach forgives EEXIST only for a qdisc it added
/// itself; one somebody else put on the device fails the attach loudly, as
/// a first attach always did.
#[derive(Debug, Default)]
pub(crate) struct TcFilterModel {
    tap_qdisc_added: AtomicBool,
    virt_qdisc_added: AtomicBool,
}

impl TcFilterModel {
    pub fn new() -> Result<Self> {
        Ok(Self::default())
    }
}

#[async_trait]
impl NetworkModel for TcFilterModel {
    fn model_type(&self) -> NetworkModelType {
        NetworkModelType::TcFilter
    }

    async fn add(&self, pair: &NetworkPair) -> Result<()> {
        let (connection, handle, _) = rtnetlink::new_connection().context("new connection")?;
        let thread_handler = tokio::spawn(connection);

        defer!({
            thread_handler.abort();
        });

        let tap_index = fetch_index(&handle, pair.tap.tap_iface.name.as_str())
            .await
            .context("fetch tap by index")?;
        let virt_index = fetch_index(&handle, pair.virt_iface.name.as_str())
            .await
            .context("fetch virt by index")?;

        let tap_hook = if pair.network_queues > 1 {
            FilterHook::IngressAndEgress
        } else {
            FilterHook::Ingress
        };
        add_filter_qdisc(&handle, tap_index as i32, tap_hook, &self.tap_qdisc_added)
            .await
            .context("add tap ingress")?;

        add_filter_qdisc(
            &handle,
            virt_index as i32,
            FilterHook::Ingress,
            &self.virt_qdisc_added,
        )
        .await
        .context("add virt ingress")?;

        // A retried attach can add a redirect its failed predecessor already
        // added. The kernel appends it as another filter instance; the
        // earlier one steals every matching packet first, so the duplicate
        // changes nothing and goes away with the qdisc.
        handle
            .traffic_filter(tap_index as i32)
            .add()
            .ingress()
            // get protocol with network byte order
            .protocol(0x0003_u16.to_be())
            .redirect(virt_index)?
            .execute()
            .await
            .context("add redirect for tap")?;

        handle
            .traffic_filter(virt_index as i32)
            .add()
            .parent(0xffff0000)
            // get protocol with network byte order
            .protocol(0x0003_u16.to_be())
            .redirect(tap_index)?
            .execute()
            .await
            .context("add redirect for virt")?;

        if pair.network_queues > 1 {
            spread_over_queues(&handle, tap_index as i32, pair.network_queues)
                .await
                .context("spread connections over the tap queues")?;
        }

        Ok(())
    }

    async fn del(&self, pair: &NetworkPair) -> Result<()> {
        let (connection, handle, _) = rtnetlink::new_connection().context("new connection")?;
        let thread_handler = tokio::spawn(connection);
        defer!({
            thread_handler.abort();
        });
        let mut links = handle
            .link()
            .get()
            .match_name(pair.virt_iface.name.clone())
            .execute();
        let virt_index = match links.try_next().await {
            Ok(Some(link)) => link.header.index,
            Ok(None) => return Ok(()),
            Err(err) if is_absent(&err) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        match handle.qdisc().del(virt_index as i32).execute().await {
            Ok(()) => {}
            Err(err) if is_absent(&err) => {}
            Err(err) => return Err(err.into()),
        }
        Ok(())
    }
}

fn is_absent(err: &rtnetlink::Error) -> bool {
    matches!(
        err,
        rtnetlink::Error::NetlinkError(msg)
            if msg.code.is_some_and(|code| {
                code.get() == -libc::ENOENT || code.get() == -libc::ENODEV
            })
    )
}

/// Add the qdisc that carries Kata's filters to the device at the given
/// index, retrying on EBUSY with linear backoff (10ms, 20ms, ...). An EEXIST
/// is forgiven only when `added_before` says an earlier attempt of this
/// attach added the qdisc, which a retry after a failure between the TC setup
/// and the device hotplug finds again; a qdisc somebody else put there fails
/// the attach.
async fn add_filter_qdisc(
    handle: &Handle,
    index: i32,
    hook: FilterHook,
    added_before: &AtomicBool,
) -> Result<(), rtnetlink::Error> {
    let mut last_err = try_add_filter_qdisc(handle, index, hook).await;
    for i in 1..QDISC_ADD_ATTEMPTS {
        match &last_err {
            Ok(()) => break,
            Err(e) if !is_ebusy(e) => break,
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(QDISC_ADD_BACKOFF_MS * i)).await;
        last_err = try_add_filter_qdisc(handle, index, hook).await;
    }
    match last_err {
        Ok(()) => {
            added_before.store(true, Ordering::SeqCst);
            Ok(())
        }
        Err(ref e) if is_eexist(e) && added_before.load(Ordering::SeqCst) => Ok(()),
        other => other,
    }
}

async fn try_add_filter_qdisc(
    handle: &Handle,
    index: i32,
    hook: FilterHook,
) -> Result<(), rtnetlink::Error> {
    if hook == FilterHook::Ingress {
        return handle.qdisc().add(index).ingress().execute().await;
    }

    // rtnetlink can't build a clsact qdisc, the one with an egress hook.
    let mut message = TcMessage::with_index(index);
    message.header.parent = TcHandle::CLSACT;
    message.header.handle = TcHandle::from(0xffff0000);
    message
        .attributes
        .push(TcAttribute::Kind("clsact".to_string()));
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::NewQueueDiscipline(message));
    request.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;

    let mut response = handle.clone().request(request)?;
    while let Some(message) = response.next().await {
        if let NetlinkPayload::Error(err) = message.payload {
            if err.code.is_some() {
                return Err(rtnetlink::Error::NetlinkError(err));
            }
        }
    }
    Ok(())
}

/// Choose the TAP queue of each packet sent to the guest from the hash of its
/// connection. By default the TAP driver uses the queue the guest last sent
/// on for that connection, which crowds many connections onto a few queues
/// and leaves a download little faster than with one queue. A retried attach
/// can add the rule twice; both instances choose the same queue.
async fn spread_over_queues(
    handle: &Handle,
    index: i32,
    queues: usize,
) -> Result<(), rtnetlink::Error> {
    let mut selector = TcU32Selector::default();
    selector.flags = TcU32SelectorFlags::Terminal;
    selector.nkeys = 1;
    selector.keys = vec![TcU32Key::default()];

    handle
        .traffic_filter(index)
        .add()
        .egress()
        // The kernel lists u32 filters of the same priority on both hooks.
        .priority(SPREAD_PRIORITY)
        // get protocol with network byte order
        .protocol(0x0003_u16.to_be())
        .u32(&[
            TcFilterU32Option::Selector(selector),
            TcFilterU32Option::Action(vec![queue_by_hash_action(queues)]),
        ])?
        .execute()
        .await
}

fn queue_by_hash_action(queues: usize) -> TcAction {
    let last_queue = u16::try_from(queues - 1).unwrap_or(u16::MAX);
    let mut generic = TcActionGeneric::default();
    generic.action = TcActionType::Pipe;
    let mut parms = vec![0; generic.buffer_len()];
    generic.emit(&mut parms);

    let option = |kind, value| TcActionOption::Other(DefaultNla::new(kind, value));
    let mut action = TcAction::default();
    action.attributes = vec![
        TcActionAttribute::Kind("skbedit".to_string()),
        TcActionAttribute::Options(vec![
            option(TCA_SKBEDIT_PARMS, parms),
            option(TCA_SKBEDIT_QUEUE_MAPPING, 0_u16.to_ne_bytes().to_vec()),
            option(
                TCA_SKBEDIT_QUEUE_MAPPING_MAX,
                last_queue.to_ne_bytes().to_vec(),
            ),
            option(
                TCA_SKBEDIT_FLAGS,
                SKBEDIT_F_TXQ_SKBHASH.to_ne_bytes().to_vec(),
            ),
        ]),
    ];
    action
}

fn is_ebusy(err: &rtnetlink::Error) -> bool {
    match err {
        rtnetlink::Error::NetlinkError(msg) => msg.code.is_some_and(|c| c.get() == -libc::EBUSY),
        _ => false,
    }
}

fn is_eexist(err: &rtnetlink::Error) -> bool {
    match err {
        rtnetlink::Error::NetlinkError(msg) => msg.code.is_some_and(|c| c.get() == -libc::EEXIST),
        _ => false,
    }
}

pub async fn fetch_index(handle: &Handle, name: &str) -> Result<u32> {
    let link = crate::network::network_pair::get_link_by_name(handle, name)
        .await
        .context("get link by name")?;
    let base = link.attrs();
    Ok(base.index)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use netlink_packet_core::Nla;
    use netlink_packet_route::tc::TcOption;
    use test_utils::skip_if_not_root;

    use super::*;
    use crate::network::network_pair::{NetworkInterface, TapInterface};
    use crate::network::utils::link::{create_link, net_test_utils::delete_link, LinkType};

    // Runs in the sudo test pass; a retried attach after one that failed
    // between the TC setup and the device hotplug finds the ingress qdisc
    // it added before, and only that must not fail the retry: a qdisc
    // somebody else put on the device is not Kata's to adopt.
    #[tokio::test]
    async fn a_retried_qdisc_add_forgives_only_its_own_earlier_work() {
        skip_if_not_root!();
        let name = "___test_qdisc";
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        let thread_handler = tokio::spawn(connection);
        defer!({
            thread_handler.abort();
        });

        for hook in [FilterHook::Ingress, FilterHook::IngressAndEgress] {
            create_link(name, LinkType::Tap, 1).unwrap();
            let index = fetch_index(&handle, name).await.unwrap() as i32;
            let added = AtomicBool::new(false);
            add_filter_qdisc(&handle, index, hook, &added)
                .await
                .unwrap();
            assert!(added.load(Ordering::SeqCst));
            add_filter_qdisc(&handle, index, hook, &added)
                .await
                .unwrap();

            // To a fresh attach the same qdisc is foreign, and the loud
            // failure tells the admin that Kata and something else want the
            // same hook.
            let foreign = AtomicBool::new(false);
            assert!(add_filter_qdisc(&handle, index, hook, &foreign)
                .await
                .is_err());
            assert!(!foreign.load(Ordering::SeqCst));
            delete_link(&handle, name).await.unwrap();
        }
    }

    fn test_pair(tap: &str, virt: &str, network_queues: usize) -> NetworkPair {
        NetworkPair {
            tap: TapInterface {
                tap_iface: NetworkInterface {
                    name: tap.into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            virt_iface: NetworkInterface {
                name: virt.into(),
                ..Default::default()
            },
            model: Arc::new(TcFilterModel::new().unwrap()),
            network_qos: false,
            network_queues,
        }
    }

    /// The filter actions on one hook of a device.
    async fn actions_on(handle: &Handle, index: u32, egress: bool) -> Vec<TcAction> {
        let request = handle.traffic_filter(index as i32).get();
        let mut filters = if egress {
            request.egress().execute()
        } else {
            request.ingress().execute()
        };
        let mut actions = vec![];
        while let Some(filter) = filters.try_next().await.unwrap() {
            for attribute in filter.attributes {
                let TcAttribute::Options(options) = attribute else {
                    continue;
                };
                for option in options {
                    if let TcOption::U32(TcFilterU32Option::Action(found)) = option {
                        actions.extend(found);
                    }
                }
            }
        }
        actions
    }

    fn kind_of(action: &TcAction) -> &str {
        action
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                TcActionAttribute::Kind(kind) => Some(kind.as_str()),
                _ => None,
            })
            .unwrap()
    }

    fn skbedit_value(action: &TcAction, kind: u16) -> Option<Vec<u8>> {
        action.attributes.iter().find_map(|attribute| {
            let TcActionAttribute::Options(options) = attribute else {
                return None;
            };
            options
                .iter()
                .filter(|option| option.kind() == kind)
                .map(|option| {
                    let mut value = vec![0; option.value_len()];
                    option.emit_value(&mut value);
                    value
                })
                .next()
        })
    }

    #[tokio::test]
    async fn only_a_multi_queue_tap_spreads_connections_over_its_queues() {
        skip_if_not_root!();
        let (tap, virt) = ("___test_spread", "___test_virt");
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        let thread_handler = tokio::spawn(connection);
        defer!({
            thread_handler.abort();
        });

        for queues in [1, 8] {
            create_link(tap, LinkType::Tap, queues).unwrap();
            create_link(virt, LinkType::Tap, 1).unwrap();
            let pair = test_pair(tap, virt, queues);
            pair.model.add(&pair).await.unwrap();
            // The same attach again, as after a failed device hotplug.
            pair.model.add(&pair).await.unwrap();

            let index = fetch_index(&handle, tap).await.unwrap();
            let redirects = actions_on(&handle, index, false).await;
            assert!(!redirects.is_empty());
            assert!(redirects.iter().all(|action| kind_of(action) == "mirred"));

            if queues > 1 {
                let spread = actions_on(&handle, index, true).await;
                assert!(!spread.is_empty());
                for action in &spread {
                    assert_eq!(kind_of(action), "skbedit");
                    assert_eq!(
                        skbedit_value(action, TCA_SKBEDIT_QUEUE_MAPPING_MAX),
                        Some(7_u16.to_ne_bytes().to_vec())
                    );
                    assert_eq!(
                        skbedit_value(action, TCA_SKBEDIT_FLAGS),
                        Some(SKBEDIT_F_TXQ_SKBHASH.to_ne_bytes().to_vec())
                    );
                }
            }
            delete_link(&handle, tap).await.unwrap();
            delete_link(&handle, virt).await.unwrap();
        }
    }

    #[tokio::test]
    async fn deleting_tc_filter_after_cni_removes_interface_is_idempotent() {
        let model = TcFilterModel::new().unwrap();
        let pair = test_pair("", "kata_missing0", 1);

        model.del(&pair).await.unwrap();
        model.del(&pair).await.unwrap();
    }
}
