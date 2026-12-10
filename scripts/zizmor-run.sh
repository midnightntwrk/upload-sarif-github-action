#!/usr/bin/env bash
# zizmor-run.sh <src_dir> <out_dir>
#
# Writes <out_dir>/zizmor.sarif and <out_dir>/zizmor-notes.txt (empty unless
# the run was degraded; action.yml turns each line into a ::warning::, since a
# workflow command printed inside an earth RUN never reaches the runner).
#
# Online, always: known-vulnerable-actions, impostor-commit and ref-confusion
# need the GitHub API, and nothing else here checks the actions a workflow
# `uses:` - tj-actions/changed-files@v35 passes every other scanner. A missing
# token is an error, not a quiet --offline: that fallback is an opt-out nobody
# chose.
#
# One exception, and it is loud: a `uses:` naming a repo the token cannot read.
# A repo-scoped GITHUB_TOKEN can never read a private repo in another org, so
# without this every scan of such a repo fails, and earth then exports no other
# scanner's SARIF either. zizmor then reruns with --no-online-audits and the
# notes file names each unreadable repo. Any other online failure stays fatal.
#
# --format=sarif suppresses zizmor's finding-severity exit codes (11+), so
# non-zero indicates a real error.
set -euo pipefail

src="$1" out="$2"
sarif="$out/zizmor.sarif" notes="$out/zizmor-notes.txt"
: > "$notes"

if ! [ -d "$src/.github/workflows" ] && ! [ -f "$src/action.yml" ] && ! [ -f "$src/action.yaml" ] \
    && ! [ -f "$src/.github/dependabot.yml" ] && ! [ -f "$src/.github/dependabot.yaml" ]; then
    echo "No GitHub workflows, composite action or dependabot config found - emitting empty SARIF"
    # shellcheck disable=SC2016 # "$schema" is a literal SARIF key
    printf '%s' '{"version":"2.1.0","$schema":"https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json","runs":[{"tool":{"driver":{"name":"zizmor","informationUri":"https://github.com/zizmorcore/zizmor"}},"results":[]}]}' > "$sarif"
    exit 0
fi

if [ -z "${GH_TOKEN:-}" ]; then
    echo "error: zizmor runs online and needs a GitHub token, but GH_TOKEN is empty." >&2
    echo "  In the action it is inputs.github_token, else github.token." >&2
    echo "  Locally: GH_TOKEN=\"\$(gh auth token)\" earth --secret GH_TOKEN +scan" >&2
    exit 2
fi

err="$(mktemp)"
trap 'rm -f "$err"' EXIT
rc=0
zizmor --format=sarif "$src" > "$sarif" 2> "$err" || rc=$?
cat "$err" >&2
[ "$rc" -eq 0 ] && exit 0

# zizmor 1.31 words it two ways: the API says
#   can't access <owner>/<repo>: missing or you have no access
# or the git fetch of its refs is refused:
#   couldn't list tags for <owner>/<repo> ... (403 Forbidden) for url
# A 403 that is a rate limit is not about access, so stays fatal.
unreadable=()
if ! grep -qi 'rate limit' "$err"; then
    mapfile -t unreadable < <({
        sed -n "s/.*can't access \([^:]*\): missing or you have no access.*/\1/p" "$err"
        if grep -q '(403 Forbidden) for url' "$err"; then
            sed -n "s/.*couldn't list [a-z]* for \([^ ]*\).*/\1/p" "$err"
        fi
    } | sort -u)
fi
if [ "${#unreadable[@]}" -eq 0 ]; then
    echo "error: zizmor exited $rc (log above)" >&2
    exit "$rc"
fi

for repo in "${unreadable[@]}"; do
    echo "zizmor: the token cannot read $repo (named in a uses:), so online audits (impostor-commit, ref-confusion, known-vulnerable-actions) were skipped for the whole repo. Pass a github_token that can read $repo to restore them." | tee -a "$notes" >&2
done
zizmor --no-online-audits --format=sarif "$src" > "$sarif"
