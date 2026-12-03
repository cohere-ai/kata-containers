#!/usr/bin/env bash
# Copyright (c) 2026 Cohere Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Puts the guest's files in one directory:
#   - the guest kernel and the root and GPU extension images built in CI
#   - the CoCo extension pinned in release.yaml, after checking its provenance
#   - the runtime config drop-in (guest.drop_in in release.yaml): kernel,
#     image, kernel params, dm-verity params and extensions, at their paths
#     under <guest.install_root>/<guest_id>
#   - guest.json: the host release it is for, its guest_id, where to install
#     it, its inputs, and the sha256 of every other file
#
# guest_id is the sha256 of `sha256sum` output for the kernel and the three
# images, in file name order, followed by the line "kernel_params <params>".
# Apart from its paths, these fix everything the drop-in sets: the dm-verity
# parameters follow from the images. It names the install directory, so the
# drop-in can carry absolute paths without knowing its own OCI digest.
#
# Usage: assemble-guest.sh <inputs dir> <output dir>
#
# <inputs dir>: the kata-static-<asset>.tar.zst tarballs from the guest build.
# <output dir>: plain files only, one per OCI layer when published.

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

guest_assets=(kernel-nvidia-gpu rootfs-image-nvidia rootfs-image-nvidia-gpu-extension)
kernel=vmlinuz-nvidia-gpu.container
image=kata-containers-nvidia.img
gpu_extension=kata-containers-nvidia-gpu-extension.img
coco_extension=kata-containers-coco-extension.img
install_root="$(pin .guest.install_root)"
drop_in="$(pin .guest.drop_in)"
kernel_params="$(pin .guest.kernel_params)"
runtime="$(pin .runtime.name)"

coco_image="$(pin .coco_extension.image)"
coco_digest="$(pin .coco_extension.digest)"
[[ "${coco_digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || die "pin coco_extension.digest in ${pins}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
share="${work}/root/opt/kata/share/kata-containers"
mkdir -p "${work}/root" "${out}"

for asset in "${guest_assets[@]}"; do
	tar --zstd --no-same-owner -xf "${inputs}/kata-static-${asset}.tar.zst" -C "${work}/root"
done

# Only an extension built by guest-components' own release workflow is
# accepted.
gh attestation verify "oci://${coco_image}@${coco_digest}" \
	--repo "$(pin .coco_extension.source_repository)" \
	--source-ref "$(pin .coco_extension.source_ref)" \
	--signer-workflow "$(pin .coco_extension.signer_workflow)"
oras pull "${coco_image}@${coco_digest}" -o "${work}/coco"
cp "${work}/coco/${coco_extension}" "${work}/coco/root_hash_coco-extension.txt" "${share}/"

# The builds install versioned files behind these names; the guest carries the
# files themselves.
for file in "${kernel}" "${image}" "${gpu_extension}" "${coco_extension}"; do
	[[ -f "${share}/${file}" ]] || die "${file} is missing from the guest inputs"
	install -m 0644 "$(readlink -f "${share}/${file}")" "${out}/${file}"
done
guest_id="$({
	(cd "${out}" && printf '%s\n' "${kernel}" "${image}" "${gpu_extension}" "${coco_extension}" \
		| LC_ALL=C sort | xargs sha256sum)
	printf 'kernel_params %s\n' "${kernel_params}"
} | sha256sum | cut -d' ' -f1)"
install_dir="${install_root}/${guest_id}"

# Each image's dm-verity parameters, written by its build. The runtime puts
# them on the kernel command line, so they are measured into RTMR2.
verity() {
	local params
	params="$(tr -d '\n' < "${share}/root_hash_$1.txt")"
	[[ "${params}" =~ ^root_hash=[0-9a-f]{64}, ]] || die "bad dm-verity parameters for $1"
	echo "${params}"
}

# Drop-ins replace arrays, so both extension images are listed.
cat > "${out}/${drop_in}" <<EOF
[hypervisor.qemu]
kernel = "${install_dir}/${kernel}"
image = "${install_dir}/${image}"
kernel_params = "${kernel_params}"
kernel_verity_params = "$(verity nvidia)"

[[hypervisor.qemu.guest_extension_images]]
name = "gpu"
path = "${install_dir}/${gpu_extension}"
verity_params = "$(verity nvidia-gpu-extension)"

[[hypervisor.qemu.guest_extension_images]]
name = "coco"
path = "${install_dir}/${coco_extension}"
verity_params = "$(verity coco-extension)"
EOF
chmod 0644 "${out}/${drop_in}"

# A guest may set only what it brings, so it cannot change the host's QEMU,
# firmware, policy or registry settings.
python3 - "${out}/${drop_in}" "${install_dir}" <<'EOF'
import sys, tomllib
config = tomllib.load(open(sys.argv[1], "rb"))
assert set(config) == {"hypervisor"} and set(config["hypervisor"]) == {"qemu"}, config.keys()
qemu = config["hypervisor"]["qemu"]
allowed = {"kernel", "image", "kernel_params", "kernel_verity_params", "guest_extension_images"}
assert set(qemu) == allowed, set(qemu) ^ allowed
paths = [qemu["kernel"], qemu["image"]] + [e["path"] for e in qemu["guest_extension_images"]]
assert all(p.startswith(sys.argv[2] + "/") for p in paths), paths
EOF

files_json="{}"
for file in "${kernel}" "${image}" "${gpu_extension}" "${coco_extension}" "${drop_in}"; do
	files_json="$(jq --arg f "${file}" --arg s "$(sha256 "${out}/${file}")" \
		'. + {($f): $s}' <<< "${files_json}")"
done
tarballs_json="{}"
for asset in "${guest_assets[@]}"; do
	tarballs_json="$(jq --arg a "${asset}" --arg s "$(sha256 "${inputs}/kata-static-${asset}.tar.zst")" \
		'. + {($a): $s}' <<< "${tarballs_json}")"
done

# Hosts install every file but the drop-in into install_dir, and the drop-in
# into config_d.
jq -n \
	--arg host_release "$(pin .host_release)" \
	--arg kata_version "$(pin .kata_static.version)" \
	--arg commit "$(git -C "${repo_root}" rev-parse HEAD)" \
	--arg driver "$(yq -e .externals.nvidia.driver.version "${repo_root}/versions.yaml")" \
	--arg runtime "${runtime}" \
	--arg guest_id "${guest_id}" \
	--arg install_dir "${install_dir}" \
	--arg config_d "/opt/kata/share/defaults/kata-containers/runtimes/${runtime}/config.d" \
	--arg drop_in "${drop_in}" \
	--arg coco "${coco_image}@${coco_digest}" \
	--argjson files "${files_json}" \
	--argjson tarballs "${tarballs_json}" \
	'{
		schema_version: 1,
		host_release: $host_release,
		kata_version: $kata_version,
		commit: $commit,
		nvidia_driver_version: $driver,
		runtime: $runtime,
		guest_id: $guest_id,
		install_dir: $install_dir,
		config_d: $config_d,
		drop_in: $drop_in,
		files_sha256: $files,
		inputs: {
			coco_extension: $coco,
			guest_tarballs_sha256: $tarballs
		}
	}' > "${out}/guest.json"

cat "${out}/${drop_in}" "${out}/guest.json"
