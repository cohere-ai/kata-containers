// Copyright 2026 Kata Contributors
//
// SPDX-License-Identifier: Apache-2.0
//

use std::{
    collections::HashMap,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{anyhow, Context, Result};
use hypervisor::Param;
use kata_types::{
    annotations::{Annotation, KATA_ANNO_CFG_HYPERVISOR_GUEST_DIGEST},
    config::{hypervisor::GuestExtensionImage, TomlConfig},
};
use protobuf::Message as ProtobufMessage;
use serde::Deserialize;
use slog::info;
use tracing::instrument;

/// Hypervisor plugins must be registered first, or hypervisor defaults are not applied.
///
/// Config override ordering(high to low):
/// 1. environment variable
/// 2. shimv2 create task option
/// 3. If above two are not set, then get default path from DEFAULT_RUNTIME_CONFIGURATIONS
/// in kata-containers/src/libs/kata-types/src/config/default.rs, in array order.
#[instrument]
pub fn load_config(an: &HashMap<String, String>, option: &Option<Vec<u8>>) -> Result<TomlConfig> {
    Ok(load_config_with_path(an, option)?.0)
}

/// Like `load_config`, also returning the configuration file that was loaded.
pub fn load_config_with_path(
    an: &HashMap<String, String>,
    option: &Option<Vec<u8>>,
) -> Result<(TomlConfig, PathBuf)> {
    let config_path = requested_config_path(option)?;
    load_config_from(an, &config_path)
}

/// Configuration file requested by the environment or the shimv2 options. An
/// empty path selects the first existing default configuration file.
fn requested_config_path(option: &Option<Vec<u8>>) -> Result<String> {
    const KATA_CONF_FILE: &str = "KATA_CONF_FILE";

    let config_path = if let Ok(path) = std::env::var(KATA_CONF_FILE) {
        if is_shipped_kata_config_path(&path) {
            path
        } else {
            return Err(anyhow!(
                "invalid KATA_CONF_FILE {:?}: only shipped Kata configuration files are accepted",
                path
            ));
        }
    } else if let Some(option) = option {
        // Parse the containerd runtime options protobuf message to extract the config path.
        // The options are passed as a serialized runtimeoptions.v1.Options protobuf message
        // from containerd's configuration (e.g., [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.kata.options]).
        match <protocols::runtimeoptions::Options as ProtobufMessage>::parse_from_bytes(option) {
            Ok(opts) => opts.config_path,
            Err(e) => {
                // Log the error but don't fail - fall back to default config paths
                let logger = slog::Logger::clone(&slog_scope::logger());
                slog::warn!(
                    logger,
                    "failed to parse containerd runtime options: {}, falling back to default config paths",
                    e
                );
                String::from("")
            }
        }
    } else {
        String::from("")
    };
    Ok(config_path)
}

/// Load `config_path`, or the first existing default configuration file when
/// it is empty, returning the configuration and the file that was loaded.
pub fn load_config_from<P: AsRef<Path> + std::fmt::Debug>(
    an: &HashMap<String, String>,
    config_path: P,
) -> Result<(TomlConfig, PathBuf)> {
    let annotation = Annotation::new(an.clone());
    // Clone a logger from global logger to ensure the logs in this function get flushed when drop
    let logger = slog::Logger::clone(&slog_scope::logger());

    info!(logger, "get config path {:?}", &config_path);
    let (mut toml_config, loaded_path) =
        TomlConfig::load_from_file(&config_path).context(format!(
            "load TOML config failed (tried {:?})",
            TomlConfig::get_default_config_file_list()
        ))?;
    annotation.update_config_by_annotation(&mut toml_config)?;
    select_guest(an, &mut toml_config)?;
    update_agent_kernel_params(&mut toml_config)?;

    // validate configuration and return the error
    toml_config.validate()?;

    info!(logger, "get config content {:?}", &toml_config);
    Ok((toml_config, loaded_path))
}

fn is_shipped_kata_config_path(config_path: &str) -> bool {
    config_path_matches_defaults(config_path, TomlConfig::get_default_config_file_list())
}

fn config_path_matches_defaults(config_path: &str, default_config_paths: Vec<PathBuf>) -> bool {
    let Ok(resolved_config_path) = std::fs::canonicalize(config_path) else {
        return false;
    };

    default_config_paths
        .into_iter()
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .any(|path| path == resolved_config_path)
}

/// What a guest release's drop-in may set: the guest it brings, never the
/// host's hypervisor, firmware, policy or registry settings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestDropIn {
    hypervisor: HashMap<String, GuestBoot>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestBoot {
    kernel: String,
    image: String,
    kernel_params: String,
    kernel_verity_params: String,
    guest_extension_images: Vec<GuestExtensionImage>,
}

/// Boots the guest release the sandbox names in the guest_digest annotation.
/// It runs after the other annotations, so they cannot override the guest,
/// and before the agent's kernel parameters are added to the guest's.
fn select_guest(an: &HashMap<String, String>, config: &mut TomlConfig) -> Result<()> {
    let Some(digest) = an.get(KATA_ANNO_CFG_HYPERVISOR_GUEST_DIGEST) else {
        return Ok(());
    };
    let hypervisor_name = config.runtime.hypervisor_name.clone();
    let hv = config
        .hypervisor
        .get_mut(&hypervisor_name)
        .ok_or_else(|| anyhow!("hypervisor {} not found in config", hypervisor_name))?;
    // A sandbox that names a guest must never boot the default one instead.
    if !hv
        .security_info
        .is_annotation_enabled(KATA_ANNO_CFG_HYPERVISOR_GUEST_DIGEST)
        || hv.guest_fetcher.is_empty()
    {
        return Err(anyhow!(
            "annotation {} is not enabled",
            KATA_ANNO_CFG_HYPERVISOR_GUEST_DIGEST
        ));
    }
    if !is_sha256_digest(digest) {
        return Err(anyhow!(
            "annotation {} must be sha256:<64 lowercase hex digits>, not {:?}",
            KATA_ANNO_CFG_HYPERVISOR_GUEST_DIGEST,
            digest
        ));
    }

    let (drop_in, report) = fetch_guest(&hv.guest_fetcher, digest)?;
    let guest = load_guest_drop_in(&drop_in, &hypervisor_name)
        .with_context(|| format!("guest {} drop-in {:?}", digest, drop_in))?;
    let logger = slog::Logger::clone(&slog_scope::logger());
    info!(logger, "guest {} from {:?}: {}", digest, drop_in, report);

    hv.boot_info.kernel = guest.kernel;
    hv.boot_info.image = guest.image;
    hv.boot_info.kernel_params = guest.kernel_params;
    hv.boot_info.kernel_verity_params = guest.kernel_verity_params;
    hv.guest_extension_images = guest.guest_extension_images;
    Ok(())
}

fn is_sha256_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Runs guest_fetcher, which installs the guest if it is missing, prints the
/// path of its drop-in, and reports on stderr where the guest was built.
fn fetch_guest(fetcher: &[String], digest: &str) -> Result<(PathBuf, String)> {
    let output = Command::new(&fetcher[0])
        .args(&fetcher[1..])
        .arg(digest)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("run guest_fetcher {:?}", fetcher[0]))?;
    if !output.status.success() {
        return Err(anyhow!(
            "guest_fetcher {:?} could not install guest {}: {}: {}",
            fetcher[0],
            digest,
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let stdout = String::from_utf8(output.stdout).context("guest_fetcher output")?;
    Ok((
        PathBuf::from(stdout.trim_end_matches('\n')),
        String::from_utf8_lossy(&output.stderr).trim().to_string(),
    ))
}

/// Reads a guest's drop-in, accepting only files in the drop-in's own
/// directory, symlinks resolved.
fn load_guest_drop_in(path: &Path, hypervisor_name: &str) -> Result<GuestBoot> {
    if !is_plain_absolute(path) {
        return Err(anyhow!("not a plain absolute path"));
    }
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("no directory"))?
        .canonicalize()
        .context("resolve the guest directory")?;
    let content = std::fs::read_to_string(path).context("read")?;
    let mut drop_in: GuestDropIn = toml::from_str(&content).context("parse")?;
    if drop_in.hypervisor.len() != 1 {
        return Err(anyhow!("sets more than one hypervisor"));
    }
    let mut guest = drop_in
        .hypervisor
        .remove(hypervisor_name)
        .ok_or_else(|| anyhow!("does not set hypervisor.{}", hypervisor_name))?;

    let in_dir = |file: &mut String| -> Result<()> {
        let resolved = Path::new(file.as_str())
            .canonicalize()
            .with_context(|| format!("resolve {:?}", file))?;
        if !is_plain_absolute(Path::new(file.as_str())) || resolved.parent() != Some(dir.as_path())
        {
            return Err(anyhow!("{:?} is not in {:?}", file, dir));
        }
        *file = resolved.to_string_lossy().into_owned();
        Ok(())
    };
    in_dir(&mut guest.kernel)?;
    in_dir(&mut guest.image)?;
    for extension in &mut guest.guest_extension_images {
        in_dir(&mut extension.path)?;
    }
    Ok(guest)
}

fn is_plain_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

// this update the agent-specfic kernel parameters into hypervisor's bootinfo
// the agent inside the VM will read from file cmdline to get the params and function
fn update_agent_kernel_params(config: &mut TomlConfig) -> Result<()> {
    let mut params = vec![];
    if let Ok(kv) = config.get_agent_kernel_params() {
        for (k, v) in kv.into_iter() {
            if let Ok(s) = Param::new(k.as_str(), v.as_str()).to_string() {
                params.push(s);
            }
        }
        if let Some(h) = config.hypervisor.get_mut(&config.runtime.hypervisor_name) {
            h.boot_info.add_kernel_params(params);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kata_types::config::hypervisor::Hypervisor;
    use rstest::rstest;
    use std::os::unix::fs::PermissionsExt;

    const DIGEST: &str = "sha256:faabca9c34ba660d494393561be7e8f04dd877b3a50fc67c2ae6d63cb5006c19";

    /// A guest directory with its files and a drop-in naming them, with
    /// `extra` appended to the drop-in's [hypervisor.qemu] table.
    fn guest_dir(extra: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().canonicalize().unwrap();
        for file in ["vmlinuz", "root.img", "gpu.img"] {
            std::fs::write(d.join(file), b"").unwrap();
        }
        let drop_in = d.join("60-cohere-guest.toml");
        std::fs::write(
            &drop_in,
            format!(
                r#"
[hypervisor.qemu]
kernel = "{d}/vmlinuz"
image = "{d}/root.img"
kernel_params = "agent.require_initdata=true"
kernel_verity_params = "root_hash=00"
{extra}

[[hypervisor.qemu.guest_extension_images]]
name = "gpu"
path = "{d}/gpu.img"
verity_params = "root_hash=11"
"#,
                d = d.display()
            ),
        )
        .unwrap();
        (dir, drop_in)
    }

    const FETCH_REPORT: &str = "guest 00, built from tag kata-guest-v0.0.0-test";

    /// A config whose guest_fetcher prints `drop_in`, and FETCH_REPORT on
    /// stderr.
    fn config_with_fetcher(dir: &Path, drop_in: &Path, enabled: bool) -> TomlConfig {
        let fetcher = dir.join("fetch");
        std::fs::write(
            &fetcher,
            format!(
                "#!/bin/sh\necho '{}' >&2\necho '{}'\n",
                FETCH_REPORT,
                drop_in.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fetcher, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut hv = Hypervisor::default();
        hv.boot_info.kernel = "/default/vmlinuz".to_string();
        hv.boot_info.kernel_params = "default".to_string();
        hv.guest_fetcher = vec![fetcher.to_string_lossy().into_owned()];
        if enabled {
            hv.security_info.enable_annotations = vec!["^guest_digest$".to_string()];
        }
        let mut config = TomlConfig::default();
        config.runtime.hypervisor_name = "qemu".to_string();
        config.hypervisor.insert("qemu".to_string(), hv);
        config
    }

    fn guest_annotation(digest: &str) -> HashMap<String, String> {
        HashMap::from([(
            KATA_ANNO_CFG_HYPERVISOR_GUEST_DIGEST.to_string(),
            digest.to_string(),
        )])
    }

    #[test]
    fn test_select_guest_boots_the_named_guest() {
        let (dir, drop_in) = guest_dir("");
        let mut config = config_with_fetcher(dir.path(), &drop_in, true);
        select_guest(&guest_annotation(DIGEST), &mut config).unwrap();

        let d = dir.path().canonicalize().unwrap();
        let hv = &config.hypervisor["qemu"];
        assert_eq!(hv.boot_info.kernel, d.join("vmlinuz").to_string_lossy());
        assert_eq!(hv.boot_info.image, d.join("root.img").to_string_lossy());
        assert_eq!(hv.boot_info.kernel_params, "agent.require_initdata=true");
        assert_eq!(hv.boot_info.kernel_verity_params, "root_hash=00");
        assert_eq!(hv.guest_extension_images.len(), 1);
        assert_eq!(
            hv.guest_extension_images[0].path,
            d.join("gpu.img").to_string_lossy()
        );
    }

    #[test]
    fn test_select_guest_without_the_annotation_keeps_the_default() {
        let (dir, drop_in) = guest_dir("");
        let mut config = config_with_fetcher(dir.path(), &drop_in, true);
        select_guest(&HashMap::new(), &mut config).unwrap();
        assert_eq!(
            config.hypervisor["qemu"].boot_info.kernel,
            "/default/vmlinuz"
        );
    }

    #[rstest]
    #[case::not_enabled(DIGEST, false)]
    #[case::tag_instead_of_digest("kata-guest-v4.4.0-cohere.1", true)]
    #[case::option_injection("--config=/tmp/x", true)]
    #[case::uppercase_hex(
        "sha256:FAABCA9C34BA660D494393561BE7E8F04DD877B3A50FC67C2AE6D63CB5006C19",
        true
    )]
    fn test_select_guest_rejects(#[case] digest: &str, #[case] enabled: bool) {
        let (dir, drop_in) = guest_dir("");
        let mut config = config_with_fetcher(dir.path(), &drop_in, enabled);
        select_guest(&guest_annotation(digest), &mut config).unwrap_err();
        assert_eq!(
            config.hypervisor["qemu"].boot_info.kernel,
            "/default/vmlinuz"
        );
    }

    #[test]
    fn test_fetch_guest_returns_where_the_guest_was_built() {
        let (dir, drop_in) = guest_dir("");
        let config = config_with_fetcher(dir.path(), &drop_in, true);
        let (path, report) = fetch_guest(&config.hypervisor["qemu"].guest_fetcher, DIGEST).unwrap();
        assert_eq!(path, drop_in);
        assert_eq!(report, FETCH_REPORT);
    }

    #[test]
    fn test_select_guest_reports_a_failed_fetch() {
        let (dir, drop_in) = guest_dir("");
        let mut config = config_with_fetcher(dir.path(), &drop_in, true);
        let fetcher = dir.path().join("fetch");
        std::fs::write(
            &fetcher,
            "#!/bin/sh\necho 'signature does not verify' >&2\nexit 1\n",
        )
        .unwrap();
        let err = select_guest(&guest_annotation(DIGEST), &mut config).unwrap_err();
        assert!(
            format!("{:#}", err).contains("signature does not verify"),
            "{:#}",
            err
        );
    }

    #[rstest]
    #[case::host_setting(r#"path = "/bin/sh""#)]
    #[case::policy(r#"enable_annotations = [".*"]"#)]
    #[case::firmware(r#"firmware = "/tmp/OVMF.fd""#)]
    fn test_guest_drop_in_rejects_host_settings(#[case] extra: &str) {
        let (_dir, drop_in) = guest_dir(extra);
        load_guest_drop_in(&drop_in, "qemu").unwrap_err();
    }

    #[test]
    fn test_guest_drop_in_rejects_other_tables() {
        let (_dir, drop_in) = guest_dir("");
        let mut content = std::fs::read_to_string(&drop_in).unwrap();
        content.push_str("\n[runtime]\nexperimental = []\n");
        std::fs::write(&drop_in, content).unwrap();
        load_guest_drop_in(&drop_in, "qemu").unwrap_err();
    }

    #[test]
    fn test_guest_drop_in_must_be_for_the_hypervisor() {
        let (_dir, drop_in) = guest_dir("");
        load_guest_drop_in(&drop_in, "dragonball").unwrap_err();
    }

    #[test]
    fn test_guest_drop_in_rejects_files_outside_its_directory() {
        let (dir, drop_in) = guest_dir("");
        let outside = tempfile::tempdir().unwrap();
        let kernel = outside.path().join("vmlinuz");
        std::fs::write(&kernel, b"").unwrap();

        let d = dir.path().canonicalize().unwrap();
        let content = std::fs::read_to_string(&drop_in).unwrap();
        for path in [
            kernel.clone(),
            d.join("..")
                .join(dir.path().file_name().unwrap())
                .join("vmlinuz"),
        ] {
            std::fs::write(
                &drop_in,
                content.replace(&format!("{}/vmlinuz", d.display()), &path.to_string_lossy()),
            )
            .unwrap();
            load_guest_drop_in(&drop_in, "qemu").unwrap_err();
        }

        std::fs::remove_file(d.join("vmlinuz")).unwrap();
        std::os::unix::fs::symlink(&kernel, d.join("vmlinuz")).unwrap();
        std::fs::write(&drop_in, &content).unwrap();
        load_guest_drop_in(&drop_in, "qemu").unwrap_err();
    }

    #[derive(Debug)]
    enum ConfigPathCase {
        Shipped,
        NonShipped,
        NonExistent,
        Empty,
    }

    #[rstest]
    #[case::shipped_config_is_accepted(ConfigPathCase::Shipped, true)]
    #[case::non_shipped_config_is_rejected(ConfigPathCase::NonShipped, false)]
    #[case::non_existent_path_is_rejected(ConfigPathCase::NonExistent, false)]
    #[case::empty_path_is_rejected(ConfigPathCase::Empty, false)]
    fn test_config_path_matches_defaults(
        #[case] path_case: ConfigPathCase,
        #[case] expected: bool,
    ) {
        let tmpdir = tempfile::tempdir().unwrap();
        let shipped_path = tmpdir.path().join("shipped.toml");
        let non_shipped_path = tmpdir.path().join("malicious.toml");
        std::fs::write(&shipped_path, b"[hypervisor.qemu]\n").unwrap();
        std::fs::write(&non_shipped_path, b"[hypervisor.qemu]\n").unwrap();

        // Only the shipped path is treated as a default config location.
        let default_config_paths = vec![shipped_path.clone()];

        let config_path = match path_case {
            ConfigPathCase::Shipped => shipped_path.to_string_lossy().to_string(),
            ConfigPathCase::NonShipped => non_shipped_path.to_string_lossy().to_string(),
            ConfigPathCase::NonExistent => tmpdir
                .path()
                .join("nonexistent.toml")
                .to_string_lossy()
                .to_string(),
            ConfigPathCase::Empty => String::new(),
        };

        assert_eq!(
            config_path_matches_defaults(&config_path, default_config_paths),
            expected,
            "case {:?}: unexpected result for path {:?}",
            path_case,
            config_path,
        );
    }
}
