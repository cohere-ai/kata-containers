#!/usr/bin/env bash
# Copyright (c) 2026 Cohere Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Pushes a release to ghcr.io/<repository>/<package>:
#   - a pushed <package>-v* tag publishes to <package>:<tag>, if the tagged
#     commit is on a cohere-* branch
#   - a manual run on a branch publishes to <package>-dev:<branch>-<commit>
#   - a name is never reused: "Re-run all jobs" publishes <name>-r<attempt>
# and writes image= and digest= to $GITHUB_OUTPUT for the provenance step.
#
# Consumers accept a release only if its provenance has
# --source-ref refs/tags/<tag> and this repository's release workflow as
# --signer-workflow. Dev packages never pass that check.
#
# Usage: publish.sh <package> <artifact type> <oras push arguments>...
# Run in GitHub Actions, from the directory holding the files to push, in a
# checkout with the cohere-* branches fetched (fetch-depth: 0).

set -o errexit
set -o nounset
set -o pipefail

package="${1:?package}"
artifact_type="${2:?artifact type}"
shift 2

die() { echo "::error::$*" >&2; exit 1; }

: "${GITHUB_EVENT_NAME:?}" "${GITHUB_REF:?}" "${GITHUB_REF_NAME:?}" "${GITHUB_SHA:?}" \
	"${GITHUB_REPOSITORY:?}" "${GITHUB_RUN_ATTEMPT:?}" "${GITHUB_ACTOR:?}" \
	"${GITHUB_TOKEN:?}" "${GITHUB_OUTPUT:?}" "${GITHUB_STEP_SUMMARY:?}"

if [[ "${GITHUB_EVENT_NAME}" == push && "${GITHUB_REF}" == "refs/tags/${package}-v"* ]]; then
	image="ghcr.io/${GITHUB_REPOSITORY}/${package}"
	tag="${GITHUB_REF_NAME}"
	# Only admins can tag, so this only catches releasing an unmerged commit.
	branch=""
	while read -r candidate; do
		if git merge-base --is-ancestor "${GITHUB_SHA}" "${candidate}"; then
			branch="${candidate#origin/}"
			break
		fi
	done < <(git for-each-ref --format='%(refname:short)' 'refs/remotes/origin/cohere-*')
	[[ -n "${branch}" ]] || die "${GITHUB_SHA} is not on a cohere-* branch; merge it before tagging"
	echo "${GITHUB_REF_NAME} is on ${branch}" >> "${GITHUB_STEP_SUMMARY}"
elif [[ "${GITHUB_EVENT_NAME}" == workflow_dispatch && "${GITHUB_REF}" == refs/heads/* ]]; then
	image="ghcr.io/${GITHUB_REPOSITORY}/${package}-dev"
	tag="$(tr -c 'A-Za-z0-9_.\n-' '-' <<< "${GITHUB_REF_NAME}")-${GITHUB_SHA}"
else
	# A manual run on a tag would be signed with that tag as its source ref.
	die "${GITHUB_EVENT_NAME} on ${GITHUB_REF} does not publish; push a ${package}-v* tag or run on a branch"
fi
if [[ "${GITHUB_RUN_ATTEMPT}" -gt 1 ]]; then
	tag="${tag}-r${GITHUB_RUN_ATTEMPT}"
fi

echo "${GITHUB_TOKEN}" | oras login ghcr.io -u "${GITHUB_ACTOR}" --password-stdin
# GHCR answers "not found" both for an unused tag and for a package that does
# not exist yet (the first publish). Any other error stops the job rather than
# counting as unused.
if resolved="$(oras resolve "${image}:${tag}" 2>&1)"; then
	die "refusing to replace ${image}:${tag} (${resolved})"
elif ! grep -qi 'not found' <<< "${resolved}"; then
	die "could not check that ${image}:${tag} is unused: ${resolved}"
fi

oras push "${image}:${tag}" \
	--artifact-type "${artifact_type}" \
	--annotation "org.opencontainers.image.source=https://github.com/${GITHUB_REPOSITORY}" \
	--annotation "org.opencontainers.image.revision=${GITHUB_SHA}" \
	"$@"
digest="$(oras manifest fetch "${image}:${tag}" --descriptor | jq -r .digest)"
{
	echo "image=${image}"
	echo "digest=${digest}"
} >> "${GITHUB_OUTPUT}"
echo "\`${image}:${tag}@${digest}\`" >> "${GITHUB_STEP_SUMMARY}"
