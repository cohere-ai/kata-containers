#!/usr/bin/env bash
# Copyright (c) 2026 Cohere Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Puts the guest's files in one directory:
#   - the guest kernel and the root and GPU extension images built in CI
#   - the CoCo extension pinned in release.yaml, after checking its provenance
#   - guest.toml: the runtime settings the guest brings (kernel, image, kernel
#     params, dm-verity params, extensions), with paths relative to the
#     directory
#   - guest.json: the host release it is for, its inputs, and the sha256 of
#     every other file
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

# Only an extension built by guest-components' own workflow is accepted.
gh attestation verify "oci://${coco_image}@${coco_digest}" \
	--repo "$(pin .coco_extension.source_repository)" \
	--source-ref "$(pin .coco_extension.source_ref)"
oras pull "${coco_image}@${coco_digest}" -o "${work}/coco"
cp "${work}/coco/${coco_extension}" "${work}/coco/root_hash_coco-extension.txt" "${share}/"

# The builds install versioned files behind these names; the guest carries the
# files themselves.
for file in "${kernel}" "${image}" "${gpu_extension}" "${coco_extension}"; do
	[[ -f "${share}/${file}" ]] || die "${file} is missing from the guest inputs"
	install -m 0644 "$(readlink -f "${share}/${file}")" "${out}/${file}"
done

# Each image's dm-verity parameters, written by its build. The runtime puts
# them on the kernel command line, so they are measured into RTMR2.
verity() {
	local params
	params="$(tr -d '\n' < "${share}/root_hash_$1.txt")"
	[[ "${params}" =~ ^root_hash=[0-9a-f]{64}, ]] || die "bad dm-verity parameters for $1"
	echo "${params}"
}
nvidia_verity="$(verity nvidia)"
gpu_verity="$(verity nvidia-gpu-extension)"
coco_verity="$(verity coco-extension)"

# Hosts accept only kernel, image, kernel_params, kernel_verity_params and
# guest_extension_images from a guest, with paths inside its directory.
cat > "${out}/guest.toml" <<EOF
kernel = "${kernel}"
image = "${image}"
kernel_params = "$(pin .guest.kernel_params)"
kernel_verity_params = "${nvidia_verity}"

[[guest_extension_images]]
name = "gpu"
path = "${gpu_extension}"
verity_params = "${gpu_verity}"

[[guest_extension_images]]
name = "coco"
path = "${coco_extension}"
verity_params = "${coco_verity}"
EOF
chmod 0644 "${out}/guest.toml"

python3 - "${out}/guest.toml" <<'EOF'
import sys, tomllib
guest = tomllib.load(open(sys.argv[1], "rb"))
allowed = {"kernel", "image", "kernel_params", "kernel_verity_params", "guest_extension_images"}
assert set(guest) <= allowed, set(guest) - allowed
EOF

files_json="{}"
for file in "${kernel}" "${image}" "${gpu_extension}" "${coco_extension}" guest.toml; do
	files_json="$(jq --arg f "${file}" --arg s "$(sha256 "${out}/${file}")" \
		'. + {($f): $s}' <<< "${files_json}")"
done
tarballs_json="{}"
for asset in "${guest_assets[@]}"; do
	tarballs_json="$(jq --arg a "${asset}" --arg s "$(sha256 "${inputs}/kata-static-${asset}.tar.zst")" \
		'. + {($a): $s}' <<< "${tarballs_json}")"
done

jq -n \
	--arg host_release "$(pin .host_release)" \
	--arg kata_version "$(pin .kata_static.version)" \
	--arg commit "$(git -C "${repo_root}" rev-parse HEAD)" \
	--arg driver "$(yq -e .externals.nvidia.driver.version "${repo_root}/versions.yaml")" \
	--arg coco "${coco_image}@${coco_digest}" \
	--argjson files "${files_json}" \
	--argjson tarballs "${tarballs_json}" \
	'{
		schema_version: 1,
		host_release: $host_release,
		kata_version: $kata_version,
		commit: $commit,
		nvidia_driver_version: $driver,
		files_sha256: $files,
		inputs: {
			coco_extension: $coco,
			guest_tarballs_sha256: $tarballs
		}
	}' > "${out}/guest.json"

cat "${out}/guest.toml" "${out}/guest.json"
