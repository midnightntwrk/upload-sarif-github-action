#!/usr/bin/env bash
# run-scanners.sh <flags_file> <earthfile_ref> <user_source_dir> [earth options...]
#
#   EARTH=/tmp/earth scripts/run-scanners.sh "$RUNNER_TEMP/scan-flags" \
#     "$ACTION_PATH" "$GITHUB_WORKSPACE" --secret GH_TOKEN
#
# Runs +scan once: every scanner in parallel. When any one fails, earth cancels
# the rest and exports no SARIF at all, so that path then runs each enabled
# scanner alone, in turn, to salvage the results of the ones that work.
# Sequential, not parallel: every target stages the source through the LOCALLY
# +user-source, which rewrites one directory beside the Earthfile, and two earth
# processes doing that at once would race.
#
# Exits non-zero naming each scanner that failed on its own, so a broken
# scanner still fails the action - it just no longer takes the others with it.
set -uo pipefail

flags_file="$1" ref="$2" src="$3"
shift 3
earth="${EARTH:-/tmp/earth}"

mapfile -t flags < "$flags_file"
declare -A flag=()
for f in "${flags[@]}"; do
    kv="${f#--}"
    flag["${kv%%=*}"]="${kv#*=}"
done

"$earth" "$@" "$ref+scan" --USER_SOURCE_DIR="$src" "${flags[@]}" && exit 0

echo "::warning::earth +scan failed, and a failed target cancels the others. Rerunning each scanner alone to keep the results of the ones that work."
failed=()
for target in opengrep scorecard checkov zizmor trivy gitleaks osv; do
    skip="SKIP_${target^^}_SCAN"
    [ "${flag[$skip]:-false}" = true ] && continue
    args=(--USER_SOURCE_DIR="$src")
    case "$target" in
        scorecard) args+=(--SCORECARD_CHECKS="${flag[SCORECARD_CHECKS]:-}") ;;
        osv) args+=(--LICENSES_ALLOWLIST="${flag[LICENSES_ALLOWLIST]:-default}") ;;
    esac
    echo "::group::earth +$target"
    "$earth" "$@" "$ref+$target" "${args[@]}" || failed+=("$target")
    echo "::endgroup::"
done

if [ "${#failed[@]}" -gt 0 ]; then
    echo "::error::scanner(s) failed: ${failed[*]}. The others' SARIF is kept; the earth log in each group above names the error."
    exit 1
fi
echo "::warning::+scan failed but every scanner passed alone - a transient failure, or two targets that conflict when run together."
