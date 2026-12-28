#!/usr/bin/env bash
# Copyright (c) 2026 Cohere Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Builds the host release bundle:
#   - starts from upstream kata-static, pinned in release.yaml
#   - replaces upstream's QEMU and OVMF with ours, built from source
#   - removes upstream's NVIDIA guest; the guest release installs ours
#   - installs our shim, and kata-guest-fetch with its config from release.yaml
#     and the systemd timer that removes unused guests
#   - generates config.d/50-cohere.toml from the host settings in release.yaml
#   - records QEMU's binary, source and build files in share/cohere/qemu-build.json
#
# Usage: assemble-host.sh <inputs dir> <output dir>
#
# <inputs dir>: containerd-shim-kata-v2, kata-guest-fetch,
# kata-static-qemu-tdx-experimental.tar.zst and kata-static-ovmf-tdx.tar.zst.
# <output dir>: kata-host.tar.zst (an /opt/kata tree to extract at /) and
# host.json (every input digest).

set -o errexit
set -o nounset
set -o pipefail

script_dir="$(dirname "$(readlink -f "$0")")"
repo_root="$(cd "${script_dir}/../../.." && pwd)"
pins="${script_dir}/release.yaml"
inputs="$(readlink -f "${1:?inputs dir}")"
out="$(readlink -f "${2:?output dir}")"

pin() { yq -e "$1" "${pins}"; }
dep() { yq -e "$1" "${repo_root}/versions.yaml"; }
die() { echo "ERROR: $*" >&2; exit 1; }
sha256() { sha256sum "$1" | cut -d' ' -f1; }

[[ "$(pin .host_release)" == "kata-host-v$(pin .kata_static.version)-cohere."* ]] \
	|| die "host_release must start with kata-host-v$(pin .kata_static.version)-cohere."
runtime="$(pin .runtime.name)"
guest_root="$(pin .guest.install_root)"
guest_fetch="/opt/kata/bin/kata-guest-fetch"
guest_fetch_config="/opt/kata/share/defaults/kata-containers/runtimes/${runtime}/kata-guest-fetch.json"
guest_units="/opt/kata/share/kata-guest-fetch/systemd"
qemu_tarball="${inputs}/kata-static-qemu-tdx-experimental.tar.zst"
ovmf_tarball="${inputs}/kata-static-ovmf-tdx.tar.zst"
qemu_build_record="/opt/kata/share/cohere/qemu-build.json"
# The files upstream keys its cached QEMU builds on (calc_qemu_files_sha256sum
# in tools/packaging/scripts/lib.sh), hashed from git's sorted listing.
qemu_build_files_sha256="$(git -C "${repo_root}" ls-tree -r HEAD -- \
	tools/packaging/qemu \
	tools/packaging/static-build/qemu.blacklist \
	tools/packaging/static-build/scripts \
	tools/packaging/static-build/qemu \
	tools/packaging/scripts/configure-hypervisor.sh | sha256sum | cut -d' ' -f1)"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
root="${work}/root"
share="${root}/opt/kata/share/kata-containers"
config_dir="${root}/opt/kata/share/defaults/kata-containers/runtimes/${runtime}"
mkdir -p "${root}" "${out}"

curl -fsSL -o "${work}/kata-static.tar.zst" "$(pin .kata_static.url)"
echo "$(pin .kata_static.sha256)  ${work}/kata-static.tar.zst" | sha256sum -c -
tar --zstd --no-same-owner -xf "${work}/kata-static.tar.zst" -C "${root}"

# Upstream's QEMU and OVMF go first, so nothing of theirs survives next to
# ours.
rm -rf "${root}/opt/kata/bin/qemu-system-x86_64-tdx-experimental" \
	"${root}/opt/kata/share/kata-qemu-tdx-experimental" \
	"${root}/opt/kata/lib/kata-qemu-tdx-experimental" \
	"${root}/opt/kata/share/ovmf/OVMF.inteltdx.fd"
tar --zstd --no-same-owner -xf "${qemu_tarball}" -C "${root}"
tar --zstd --no-same-owner -xf "${ovmf_tarball}" -C "${root}"

# The guest release installs the guest; without one, pods fail to start. In
# kata-static 4.4.0 these globs match only upstream's NVIDIA guest.
rm -f "${share}"/*nvidia* "${share}"/*coco-extension*

install -m 0755 "${inputs}/containerd-shim-kata-v2" \
	"${root}/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"
install -m 0755 "${inputs}/kata-guest-fetch" "${root}${guest_fetch}"

# The runtime reads config.d next to its config, so the release config gets a
# directory of its own instead of sharing runtime-rs/config.d.
mkdir -p "${config_dir}/config.d"
install -m 0644 \
	"${root}/opt/kata/share/defaults/kata-containers/runtime-rs/configuration-qemu-nvidia-gpu-tdx-runtime-rs.toml" \
	"${config_dir}/configuration-${runtime}.toml"

yq -o json -e '.guest_fetch' "${pins}" | jq \
	--arg host_release "$(pin .host_release)" \
	--arg runtime "${runtime}" \
	--arg install_root "${guest_root}" \
	--arg drop_in "$(pin .guest.drop_in)" \
	--arg config_d "${config_dir#"${root}"}/config.d" \
	'. + {host_release: $host_release, runtime: $runtime, install_root: $install_root, drop_in: $drop_in, config_d: $config_d}' \
	> "${root}${guest_fetch_config}"
chmod 0644 "${root}${guest_fetch_config}"

# Consumers link these into systemd and enable the timer.
units="${root}${guest_units}"
mkdir -p "${units}"
cat > "${units}/kata-guest-gc.service" <<EOF
[Unit]
Description=Remove the Kata guests no sandbox needs
After=containerd.service

[Service]
Type=oneshot
ExecStart=${guest_fetch} --config ${guest_fetch_config} gc
Nice=10
IOSchedulingClass=idle
EOF
cat > "${units}/kata-guest-gc.timer" <<EOF
[Unit]
Description=Remove the Kata guests no sandbox needs, hourly

[Timer]
OnBootSec=15min
OnUnitActiveSec=1h
RandomizedDelaySec=5min

[Install]
WantedBy=timers.target
EOF
chmod 0644 "${units}"/kata-guest-gc.*

# kernel and image point directly under the guests' root, where no guest
# installs, so a host without the guest release never falls back to another
# guest. Upstream's kernel_verity_params and extension paths are left for the
# guest's drop-in to replace; they do not match any file this bundle ships.
# The guest pulls images itself (force_guest_pull). A pod can set only:
#   - its init-data, measured into MRCONFIGID; a pod without one gets
#     default-initdata.toml, whose policy denies every agent request
#   - the guest it boots, by digest; guest_fetcher installs it if
#     guest_fetch in release.yaml allows it, else the pod fails to start
cat > "${config_dir}/config.d/50-cohere.toml" <<EOF
[hypervisor.qemu]
kernel = "${guest_root}/vmlinuz-nvidia-gpu.container"
image = "${guest_root}/kata-containers-nvidia.img"
tdx_quote_generation_service_socket_port = $(pin .runtime.qgs_port)
qmp_connect_timeout_ms = $(pin .runtime.qmp_connect_timeout_ms)
network_queues = $(pin .runtime.network_queues)
enable_annotations = ["^cc_init_data$", "^guest_digest$"]
guest_fetcher = ["${guest_fetch}", "--config", "${guest_fetch_config}"]
initdata = '''
$(cat "${script_dir}/default-initdata.toml")
'''

[agent.kata]
image_registry_auth_file = "$(pin .runtime.registry_auth_file)"

[runtime]
experimental = ["force_guest_pull"]
EOF
chmod 0644 "${config_dir}/config.d/50-cohere.toml"

# A broken heredoc would ship a config whose pods have no default policy, and a
# moved upstream path would leave the config pointing at upstream's QEMU or
# OVMF, or at nothing.
python3 - "${config_dir}" "${runtime}" "${root}" <<'EOF'
import json, os, sys, tomllib
config_dir, runtime, root = sys.argv[1:]
base = tomllib.load(open(f"{config_dir}/configuration-{runtime}.toml", "rb"))["hypervisor"]["qemu"]
qemu = tomllib.load(open(f"{config_dir}/config.d/50-cohere.toml", "rb"))["hypervisor"]["qemu"]
assert "policy.rego" in tomllib.loads(qemu["initdata"])["data"]
fetcher, flag, config = qemu["guest_fetcher"]
assert os.access(root + fetcher, os.X_OK) and flag == "--config", qemu["guest_fetcher"]
fetch = json.load(open(root + config))
assert fetch["tag_prefix"], config
assert os.path.isdir(root + fetch["config_d"]), fetch["config_d"]
assert base["path"] == "/opt/kata/bin/qemu-system-x86_64-tdx-experimental", base["path"]
assert base["firmware"] == "/opt/kata/share/ovmf/OVMF.inteltdx.fd", base["firmware"]
assert base["valid_hypervisor_paths"] == [base["path"]], base["valid_hypervisor_paths"]
EOF
for file in bin/qemu-system-x86_64-tdx-experimental share/ovmf/OVMF.inteltdx.fd; do
	[[ -f "${root}/opt/kata/${file}" ]] || die "/opt/kata/${file} is missing"
done

# QEMU builds are not reproducible, so cvm-measure identifies a build by its
# source and build files rather than by the binary's hash.
mkdir -p "$(dirname "${root}${qemu_build_record}")"
jq -n \
	--arg binary "/opt/kata/bin/qemu-system-x86_64-tdx-experimental" \
	--arg url "$(dep .assets.hypervisor.qemu-tdx-experimental.url)" \
	--arg ref "$(dep .assets.hypervisor.qemu-tdx-experimental.tag)" \
	--arg commit "$(dep .assets.hypervisor.qemu-tdx-experimental.commit)" \
	--arg build_files_sha256 "${qemu_build_files_sha256}" \
	'{binary: $binary, url: $url, ref: $ref, commit: $commit, build_files_sha256: $build_files_sha256}' \
	> "${root}${qemu_build_record}"
chmod 0644 "${root}${qemu_build_record}"

tar --sort=name --format=posix \
	--pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
	--mtime="@$(git -C "${repo_root}" log -1 --format=%ct)" --owner=0 --group=0 --numeric-owner \
	--zstd -cf "${out}/kata-host.tar.zst" -C "${root}" ./opt

# host.json is what consumers read instead of unpacking the bundle.
# oci-hpc-images checks bundle_sha256 and config_d_50_cohere_sha256 when it
# installs.
jq -n \
	--arg host_release "$(pin .host_release)" \
	--arg kata_version "$(pin .kata_static.version)" \
	--arg commit "$(git -C "${repo_root}" rev-parse HEAD)" \
	--arg runtime "${runtime}" \
	--arg guest_root "${guest_root}" \
	--arg guest_units "${guest_units}" \
	--arg kata_static_url "$(pin .kata_static.url)" \
	--arg kata_static_sha256 "$(pin .kata_static.sha256)" \
	--arg shim "$(sha256 "${inputs}/containerd-shim-kata-v2")" \
	--arg guest_fetch "$(sha256 "${inputs}/kata-guest-fetch")" \
	--arg qemu_url "$(dep .assets.hypervisor.qemu-tdx-experimental.url)" \
	--arg qemu_ref "$(dep .assets.hypervisor.qemu-tdx-experimental.tag)" \
	--arg qemu_commit "$(dep .assets.hypervisor.qemu-tdx-experimental.commit)" \
	--arg qemu_sha256 "$(sha256 "${qemu_tarball}")" \
	--arg qemu_build_files_sha256 "${qemu_build_files_sha256}" \
	--arg ovmf_url "$(dep .externals.ovmf.url)" \
	--arg ovmf_ref "$(dep .externals.ovmf.tdx.version)" \
	--arg ovmf_commit "$(dep .externals.ovmf.tdx.commit)" \
	--arg ovmf_sha256 "$(sha256 "${ovmf_tarball}")" \
	--arg config_sha256 "$(sha256 "${config_dir}/config.d/50-cohere.toml")" \
	--arg bundle_sha256 "$(sha256 "${out}/kata-host.tar.zst")" \
	'{
		schema_version: 2,
		host_release: $host_release,
		kata_version: $kata_version,
		commit: $commit,
		runtime: $runtime,
		config_path: ("/opt/kata/share/defaults/kata-containers/runtimes/" + $runtime + "/configuration-" + $runtime + ".toml"),
		guest_install_root: $guest_root,
		guest_gc_systemd_dir: $guest_units,
		inputs: {
			kata_static: {url: $kata_static_url, sha256: $kata_static_sha256},
			shim_sha256: $shim,
			guest_fetch_sha256: $guest_fetch,
			qemu: {url: $qemu_url, ref: $qemu_ref, commit: $qemu_commit, build_files_sha256: $qemu_build_files_sha256, tarball_sha256: $qemu_sha256},
			ovmf: {url: $ovmf_url, ref: $ovmf_ref, commit: $ovmf_commit, tarball_sha256: $ovmf_sha256}
		},
		config_d_50_cohere_sha256: $config_sha256,
		bundle_sha256: $bundle_sha256
	}' > "${out}/host.json"

cat "${out}/host.json"
