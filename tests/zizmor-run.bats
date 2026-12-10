#!/usr/bin/env bats
#
# scripts/zizmor-run.sh against a stub zizmor. The real one needs the network;
# what is under test is the wrapper's choice between online, degraded and fatal.

load helper

ZIZMOR_SH="$ROOT/scripts/zizmor-run.sh"

setup() {
    TMP="$(mktemp -d)"
    mkdir -p "$TMP/bin" "$TMP/src/.github/workflows" "$TMP/out"
    echo 'on: push' > "$TMP/src/.github/workflows/ci.yml"
    # Online: behaves per STUB_MODE. With --no-online-audits: always succeeds,
    # so a rerun is visible in the SARIF it writes.
    cat > "$TMP/bin/zizmor" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$STUB_LOG"
case " $* " in
  *" --no-online-audits "*) echo '{"runs":[{"tool":{"driver":{"name":"zizmor-offline"}},"results":[]}]}'; exit 0 ;;
esac
case "$STUB_MODE" in
  ok) echo '{"runs":[{"tool":{"driver":{"name":"zizmor-online"}},"results":[]}]}' ;;
  noaccess)
    echo "fatal: no audit was performed" >&2
    echo "'impostor-commit' audit failed on file:///src/.github/workflows/ci.yml" >&2
    echo "    1: couldn't list tags for acme/private-reusables" >&2
    echo "    2: can't access acme/private-reusables: missing or you have no access" >&2
    exit 1 ;;
  forbidden)
    echo "fatal: no audit was performed" >&2
    echo "    1: couldn't list tags for acme/private-reusables" >&2
    echo "    2: request error while accessing GitHub API" >&2
    echo "    3: HTTP status client error (403 Forbidden) for url (https://github.com/acme/private-reusables.git/git-upload-pack)" >&2
    exit 1 ;;
  ratelimit403)
    echo "    1: couldn't list tags for acme/public" >&2
    echo "    3: HTTP status client error (403 Forbidden): API rate limit exceeded" >&2
    exit 1 ;;
  ratelimit)
    echo "fatal: no audit was performed" >&2
    echo "    2: API rate limit exceeded" >&2
    exit 1 ;;
esac
EOF
    chmod +x "$TMP/bin/zizmor"
    export PATH="$TMP/bin:$PATH" STUB_LOG="$TMP/log" GH_TOKEN=t
}
teardown() { rm -rf "$TMP"; }

driver() { jq -r '.runs[0].tool.driver.name' "$TMP/out/zizmor.sarif"; }

@test "no workflows: empty SARIF, zizmor never runs" {
    rm -rf "$TMP/src/.github"
    run bash "$ZIZMOR_SH" "$TMP/src" "$TMP/out"
    [ "$status" -eq 0 ]
    [ "$(driver)" = zizmor ]
    [ ! -e "$TMP/log" ]
    [ ! -s "$TMP/out/zizmor-notes.txt" ]
}

@test "workflows but no token is an error, not a quiet offline run" {
    GH_TOKEN='' run bash "$ZIZMOR_SH" "$TMP/src" "$TMP/out"
    [ "$status" -eq 2 ]
    [[ "$output" == *"GH_TOKEN is empty"* ]]
    [ ! -e "$TMP/log" ]
}

@test "online run succeeds: its SARIF, no rerun, no note" {
    STUB_MODE=ok run bash "$ZIZMOR_SH" "$TMP/src" "$TMP/out"
    [ "$status" -eq 0 ]
    [ "$(driver)" = zizmor-online ]
    [ "$(wc -l < "$TMP/log")" -eq 1 ]
    [ ! -s "$TMP/out/zizmor-notes.txt" ]
}

# A repo-scoped GITHUB_TOKEN can never read a private repo in another org, so a
# reusable workflow from one would otherwise fail zizmor - and with it every
# other scanner's SARIF - on every run.
@test "unreadable uses: repo degrades to offline audits and names the repo" {
    STUB_MODE=noaccess run bash "$ZIZMOR_SH" "$TMP/src" "$TMP/out"
    [ "$status" -eq 0 ]
    [ "$(driver)" = zizmor-offline ]
    grep -q -- '--no-online-audits' "$TMP/log"
    grep -q 'acme/private-reusables' "$TMP/out/zizmor-notes.txt"
}

# Same cause, other wording: the git fetch of the repo's refs is refused. Seen
# with zizmor 1.31.1 against a real private reusable workflow.
@test "a 403 listing a uses: repo's refs degrades the same way" {
    STUB_MODE=forbidden run bash "$ZIZMOR_SH" "$TMP/src" "$TMP/out"
    [ "$status" -eq 0 ]
    [ "$(driver)" = zizmor-offline ]
    grep -q 'acme/private-reusables' "$TMP/out/zizmor-notes.txt"
}

@test "a 403 that is a rate limit stays fatal" {
    STUB_MODE=ratelimit403 run bash "$ZIZMOR_SH" "$TMP/src" "$TMP/out"
    [ "$status" -ne 0 ]
    [ "$(wc -l < "$TMP/log")" -eq 1 ]
}

@test "any other online failure stays fatal" {
    STUB_MODE=ratelimit run bash "$ZIZMOR_SH" "$TMP/src" "$TMP/out"
    [ "$status" -ne 0 ]
    [[ "$output" == *"rate limit"* ]]
    [ "$(wc -l < "$TMP/log")" -eq 1 ]
}
