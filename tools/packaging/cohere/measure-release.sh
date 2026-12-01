#!/usr/bin/env bash
# Copyright (c) 2026 Cohere Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Predicts the TD measurements (MRTD, RTMR0 to RTMR2) for each pod VM shape in
# release.yaml, with cvm-measure:
#   - without <guest dir>: for the host release's default guest
#   - with <guest dir>: for that guest booted on the host release
#
# Usage: measure-release.sh <release dir> <cvm-measure checkout> [<guest dir>]
#
# <release dir>: kata-release.tar.zst and release.json from assemble-release.sh.
# Writes measurements.json into <guest dir> if given, else into <release dir>.
#
# MRCONFIGID and RTMR3 depend on each pod (its init-data and image pulls), so
# they are not predicted here.

set -o errexit
set -o nounset
set -o pipefail

script_dir="$(dirname "$(readlink -f "$0")")"
pins="${script_dir}/release.yaml"
release="$(readlink -f "${1:?release dir}")"
cvm_measure="$(readlink -f "${2:?cvm-measure checkout}")"
guest_src="${3:+$(readlink -f "$3")}"

pin() { yq -e "$1" "${pins}"; }
die() { echo "ERROR: $*" >&2; exit 1; }

# The workflow checks out the pin, but this also runs locally, where another
# cvm-measure commit could predict different registers.
want_commit="$(pin .cvm_measure.commit)"
have_commit="$(git -C "${cvm_measure}" rev-parse HEAD)"
[[ "${have_commit}" == "${want_commit}" ]] || die "cvm-measure is at ${have_commit}, release.yaml pins ${want_commit}"

config_path="$(jq -er .config_path "${release}/release.json")"
platform="${cvm_measure}/$(pin .cvm_measure.platform)"

# Measure the bundle as a host installs it: extracted at a root, with the
# runtime config at the path release.json records.
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
tar --zstd --no-same-owner -xf "${release}/kata-release.tar.zst" -C "${work}"

# The host merges a guest's guest.toml over the release config, as this
# drop-in after 50-cohere.toml does. Paths do not reach the measurements.
measured="${release}/release.json"
output="${release}/measurements.json"
if [[ -n "${guest_src}" ]]; then
	host_release="$(jq -er .host_release "${release}/release.json")"
	[[ "$(jq -er .host_release "${guest_src}/guest.json")" == "${host_release}" ]] \
		|| die "the guest was made for another host release than ${host_release}"
	guest_dir="/opt/kata/share/kata-containers/guest-under-test"
	mkdir -p "${work}${guest_dir}"
	cp "${guest_src}"/* "${work}${guest_dir}/"
	python3 - "${guest_src}/guest.toml" "${guest_dir}" \
		> "${work}$(dirname "${config_path}")/config.d/60-guest.toml" <<'EOF'
import json, sys, tomllib
guest = tomllib.load(open(sys.argv[1], "rb"))
d = sys.argv[2] + "/"
print("[hypervisor.qemu]")
for key in ("kernel", "image"):
    print(f"{key} = {json.dumps(d + guest[key])}")
for key in ("kernel_params", "kernel_verity_params"):
    print(f"{key} = {json.dumps(guest[key])}")
for e in guest["guest_extension_images"]:
    print("\n[[hypervisor.qemu.guest_extension_images]]")
    print(f"name = {json.dumps(e['name'])}")
    print(f"path = {json.dumps(d + e['path'])}")
    print(f"verity_params = {json.dumps(e['verity_params'])}")
EOF
	measured="${work}/measured.json"
	jq --slurpfile host "${release}/release.json" '. + {host: $host[0]}' \
		"${guest_src}/guest.json" > "${measured}"
	output="${guest_src}/measurements.json"
fi

shapes="{}"
for i in $(seq 0 $(( $(pin '.shapes | length') - 1 ))); do
	name="$(pin ".shapes[${i}].name")"
	gpus="$(pin ".shapes[${i}].gpus")"
	vcpus="$(pin ".shapes[${i}].vcpus")"
	memory_mib="$(pin ".shapes[${i}].memory_mib")"
	regs="$(cvm-measure kata-tdx --output-format json \
		--config "${work}${config_path}" --root "${work}" --platform "${platform}" \
		--vcpus "${vcpus}" --memory-mib "${memory_mib}" --gpus "${gpus}")"
	shapes="$(jq --arg n "${name}" \
		--argjson g "${gpus}" --argjson v "${vcpus}" --argjson m "${memory_mib}" \
		--argjson r "${regs}" \
		'. + {($n): {gpus: $g, vcpus: $v, memory_mib: $m,
			mrtd: $r.mrtd, rtmr0: $r.rtmr0, rtmr1: $r.rtmr1, rtmr2: $r.rtmr2}}' \
		<<< "${shapes}")"
done

# measurements.json embeds release.json, or guest.json with its host's
# release.json, so the registers travel with the inputs that produced them.
jq --arg repo "$(pin .cvm_measure.repository)" --arg commit "${want_commit}" \
	--arg platform "$(pin .cvm_measure.platform)" \
	--argjson shapes "${shapes}" \
	'{schema_version: 1} + . + {
		cvm_measure: {repository: $repo, commit: $commit, platform: $platform},
		shapes: $shapes
	}' "${measured}" > "${output}"

cat "${output}"
