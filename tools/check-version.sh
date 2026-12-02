#!/usr/bin/env bash
# A pull request's template is one patch level above the version on upstream
# master, and keeps that version until the pull request merges.
#
# On the upstream repository itself, and in a local checkout, master's own
# version is accepted too: a change that leaves the template alone (a
# dependency bump, a docs fix) keeps it. Only CI in a fork demands the bump.
#
# Usage: tools/check-version.sh [UPSTREAM_TEMPLATE_URL]
set -euo pipefail

TMPL="iApp/MIDEYE_SHIELD.tmpl"
UPSTREAM_REPO="EvTheFuture/F5-Mideye-Shield-iApp"
UPSTREAM="${1:-${UPSTREAM_TEMPLATE_URL:-https://raw.githubusercontent.com/${UPSTREAM_REPO}/master/iApp/MIDEYE_SHIELD.tmpl}}"

version_of() { sed -n 's/^# IAPP_VERSION:[[:space:]]*//p' | head -1; }

OURS="$(version_of < "${TMPL}")"
THEIRS="$(curl -fsSL "${UPSTREAM}" | version_of)"
[ -n "${OURS}" ]   || { echo "check-version: no IAPP_VERSION in ${TMPL}" >&2; exit 1; }
[ -n "${THEIRS}" ] || { echo "check-version: no IAPP_VERSION at ${UPSTREAM}" >&2; exit 1; }

IFS=. read -r MAJ MIN PATCH <<< "${THEIRS}"
WANT="${MAJ}.${MIN}.$((PATCH + 1))"

if [ "${OURS}" = "${THEIRS}" ] && { [ -z "${GITHUB_REPOSITORY:-}" ] || [ "${GITHUB_REPOSITORY}" = "${UPSTREAM_REPO}" ]; }; then
    echo "Template version ${OURS} equals upstream master: right if the template is unchanged, otherwise use ${WANT}. ✔"
    exit 0
fi
if [ "${OURS}" != "${WANT}" ]; then
    echo "check-version: template is ${OURS}; upstream master is ${THEIRS}, so it must be ${WANT}. Run: make VERSION=${WANT}" >&2
    exit 1
fi
echo "Template version ${OURS} is one patch above upstream ${THEIRS}. ✔"
