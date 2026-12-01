#!/usr/bin/env bash
# Copyright (c) 2026 Cohere Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Builds the host release bundle:
#   - starts from upstream kata-static (QEMU, OVMF), pinned in release.yaml
#   - replaces upstream's NVIDIA guest with ours, as the default guest
#   - installs our shim
#   - generates config.d/50-cohere.toml from the guest's guest.toml and the
#     host settings in release.yaml
#
# Usage: assemble-release.sh <inputs dir> <output dir>
#
# <inputs dir>: containerd-shim-kata-v2, and guest/ from assemble-guest.sh.
# <output dir>: kata-release.tar.zst (an /opt/kata tree to extract at /) and
# release.json (every input digest).
#
# The bundle is reproducible: the same inputs give the same bundle_sha256.

set -o errexit
set -o nounset
set -o pipefail

script_dir="$(dirname "$(readlink -f "$0")")"
repo_root="$(cd "${script_dir}/../../.." && pwd)"
pins="${script_dir}/release.yaml"
inputs="$(readlink -f "${1:?inputs dir}")"
out="$(readlink -f "${2:?output dir}")"

pin() { yq -e "$1" "${pins}"; }
die() { echo "ERROR: $*" >&2; exit 1; }
sha256() { sha256sum "$1" | cut -d' ' -f1; }

[[ "$(pin .host_release)" == "kata-v$(pin .kata_static.version)-cohere."* ]] \
	|| die "host_release must start with kata-v$(pin .kata_static.version)-cohere."
runtime="$(pin .runtime.name)"
guest_src="${inputs}/guest"
# The default guest gets a directory of its own, laid out like a guest a host
# pulls, so both are configured from the same guest.toml.
guest_dir="/opt/kata/share/kata-containers/guest"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
root="${work}/root"
share="${root}/opt/kata/share/kata-containers"
config_dir="${root}/opt/kata/share/defaults/kata-containers/runtimes/${runtime}"
mkdir -p "${root}" "${out}"

# Upstream's release is the base: QEMU, OVMF and the runtime config.
curl -fsSL -o "${work}/kata-static.tar.zst" "$(pin .kata_static.url)"
echo "$(pin .kata_static.sha256)  ${work}/kata-static.tar.zst" | sha256sum -c -
tar --zstd --no-same-owner -xf "${work}/kata-static.tar.zst" -C "${root}"

# Upstream's NVIDIA guest is replaced by ours, so the bundle carries one guest.
for file in vmlinuz-nvidia-gpu.container vmlinux-nvidia-gpu.container \
	kata-containers-nvidia.img kata-containers-nvidia-gpu-extension.img \
	kata-containers-coco-extension.img root_hash_nvidia.txt \
	root_hash_nvidia-gpu-extension.txt root_hash_coco-extension.txt; do
	[[ -e "${share}/${file}" || -L "${share}/${file}" ]] || continue
	rm -f "$(readlink -f "${share}/${file}")" "${share}/${file}"
done

[[ "$(jq -r .host_release "${guest_src}/guest.json")" == "$(pin .host_release)" ]] \
	|| die "the guest was made for another host release"
guest="$(python3 -c 'import json, sys, tomllib; print(json.dumps(tomllib.load(open(sys.argv[1], "rb"))))' \
	"${guest_src}/guest.toml")"
jq -e '[.kernel, .image, .guest_extension_images[].path]
	| all(test("^[A-Za-z0-9][A-Za-z0-9._-]*$"))' <<< "${guest}" >/dev/null \
	|| die "guest.toml paths must be file names in the guest directory"
mkdir -p "${root}${guest_dir}"
for file in $(jq -r '.kernel, .image, .guest_extension_images[].path' <<< "${guest}") guest.toml guest.json; do
	install -m 0644 "${guest_src}/${file}" "${root}${guest_dir}/${file}"
done
g() { jq -er "$1" <<< "${guest}"; }
extensions="$(jq -r --arg d "${guest_dir}" '.guest_extension_images[] |
	"\n[[hypervisor.qemu.guest_extension_images]]\nname = \(.name | tojson)\npath = \(($d + "/" + .path) | tojson)\nverity_params = \(.verity_params | tojson)"' \
	<<< "${guest}")"

install -m 0755 "${inputs}/containerd-shim-kata-v2" \
	"${root}/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"

# The runtime reads config.d next to its config, so the release config gets a
# directory of its own instead of sharing runtime-rs/config.d.
mkdir -p "${config_dir}/config.d"
install -m 0644 \
	"${root}/opt/kata/share/defaults/kata-containers/runtime-rs/configuration-qemu-nvidia-gpu-tdx-runtime-rs.toml" \
	"${config_dir}/configuration-${runtime}.toml"

# The kernel, image, parameters and extension images come from guest.toml.
# The runtime puts the dm-verity parameters on the kernel command line, so
# they are measured into RTMR2. Drop-ins replace arrays, so both extension
# images are listed. The guest pulls images itself (force_guest_pull). The only
# annotation a pod can set is its init-data, measured into MRCONFIGID; a pod
# without one gets default-initdata.toml, whose policy denies every agent
# request.
cat > "${config_dir}/config.d/50-cohere.toml" <<EOF
[hypervisor.qemu]
kernel = "${guest_dir}/$(g .kernel)"
image = "${guest_dir}/$(g .image)"
kernel_params = "$(g .kernel_params)"
kernel_verity_params = "$(g .kernel_verity_params)"
tdx_quote_generation_service_socket_port = $(pin .runtime.qgs_port)
qmp_connect_timeout_ms = $(pin .runtime.qmp_connect_timeout_ms)
enable_annotations = ["^cc_init_data$"]
initdata = '''
$(cat "${script_dir}/default-initdata.toml")
'''
${extensions}

[agent.kata]
image_registry_auth_file = "$(pin .runtime.registry_auth_file)"

[runtime]
experimental = ["force_guest_pull"]
EOF
chmod 0644 "${config_dir}/config.d/50-cohere.toml"

# A broken heredoc would ship a config whose pods have no default policy or a
# different guest than guest.toml describes.
python3 - "${config_dir}/config.d/50-cohere.toml" "${guest_src}/guest.toml" "${guest_dir}" <<'EOF'
import sys, tomllib
qemu = tomllib.load(open(sys.argv[1], "rb"))["hypervisor"]["qemu"]
guest = tomllib.load(open(sys.argv[2], "rb"))
d = sys.argv[3] + "/"
assert "policy.rego" in tomllib.loads(qemu["initdata"])["data"]
for key in ("kernel", "image"):
    assert qemu[key] == d + guest[key], key
for key in ("kernel_params", "kernel_verity_params"):
    assert qemu[key] == guest[key], key
assert qemu["guest_extension_images"] == [
    dict(e, path=d + e["path"]) for e in guest["guest_extension_images"]
]
EOF

# Fixed entry order, mtimes and owners, so a rebuild of the same commit can be
# compared byte for byte.
source_date_epoch="$(git -C "${repo_root}" log -1 --format=%ct)"
tar --sort=name --format=posix \
	--pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
	--mtime="@${source_date_epoch}" --owner=0 --group=0 --numeric-owner \
	--zstd -cf "${out}/kata-release.tar.zst" -C "${root}" ./opt

# release.json is what consumers read instead of unpacking the bundle.
# oci-hpc-images checks bundle_sha256 and config_d_50_cohere_sha256 when it
# installs; integritee derives policy from the inputs and verity parameters.
jq -n \
	--arg host_release "$(pin .host_release)" \
	--arg kata_version "$(pin .kata_static.version)" \
	--arg commit "$(git -C "${repo_root}" rev-parse HEAD)" \
	--arg driver "$(yq -e .externals.nvidia.driver.version "${repo_root}/versions.yaml")" \
	--arg runtime "${runtime}" \
	--arg guest_dir "${guest_dir}" \
	--arg kata_static_url "$(pin .kata_static.url)" \
	--arg kata_static_sha256 "$(pin .kata_static.sha256)" \
	--arg shim "$(sha256 "${inputs}/containerd-shim-kata-v2")" \
	--arg config_sha256 "$(sha256 "${config_dir}/config.d/50-cohere.toml")" \
	--arg bundle_sha256 "$(sha256 "${out}/kata-release.tar.zst")" \
	--argjson guest_toml "${guest}" \
	--argjson guest_json "$(cat "${guest_src}/guest.json")" \
	'{
		host_release: $host_release,
		kata_version: $kata_version,
		commit: $commit,
		nvidia_driver_version: $driver,
		runtime: $runtime,
		config_path: ("/opt/kata/share/defaults/kata-containers/runtimes/" + $runtime + "/configuration-" + $runtime + ".toml"),
		kernel_params: $guest_toml.kernel_params,
		kernel_verity_params: $guest_toml.kernel_verity_params,
		default_guest: ({path: $guest_dir, guest_toml: $guest_toml} + $guest_json),
		inputs: {
			kata_static: {url: $kata_static_url, sha256: $kata_static_sha256},
			shim_sha256: $shim
		},
		config_d_50_cohere_sha256: $config_sha256,
		bundle_sha256: $bundle_sha256
	}' > "${out}/release.json"

cat "${out}/release.json"
