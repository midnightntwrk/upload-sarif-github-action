#!/usr/bin/env bats
#
# scripts/run-scanners.sh against a stub earth. earth cancels every sibling
# target when one fails and exports no SARIF at all, so one broken scanner used
# to leave nothing to upload. The wrapper must salvage the others' results and
# still fail.

load helper

RUN_SH="$ROOT/scripts/run-scanners.sh"
ALL="opengrep scorecard checkov zizmor trivy gitleaks osv"

setup() {
    TMP="$(mktemp -d)"
    mkdir -p "$TMP/reports"
    # Arguments are logged one call per line. +scan builds every enabled
    # target and fails if any does - writing nothing, as earth does.
    cat > "$TMP/earth" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$STUB_LOG"
target=""
for a in "$@"; do case "$a" in *+*) target="${a##*+}" ;; esac; done
if [ "$target" = scan ]; then
    for t in $STUB_FAIL; do echo "$t *failed*" >&2; exit 1; done
    for t in $STUB_ENABLED; do echo '{"runs":[]}' > "$STUB_OUT/$t.sarif"; done
    exit 0
fi
case " $STUB_FAIL " in *" $target "*) echo "$target *failed*" >&2; exit 1 ;; esac
echo '{"runs":[]}' > "$STUB_OUT/$target.sarif"
EOF
    chmod +x "$TMP/earth"
    export EARTH="$TMP/earth" STUB_LOG="$TMP/log" STUB_OUT="$TMP/reports" STUB_ENABLED="$ALL" STUB_FAIL=""
    flags SKIP_OPENGREP_SCAN=false
}
teardown() { rm -rf "$TMP"; }

# flags NAME=VALUE... -- a flags file as scan-flags.sh writes it, all scanners
# on unless overridden.
flags() {
    {
        echo "--SCORECARD_CHECKS=Pinned-Dependencies"
        for s in OPENGREP SCORECARD CHECKOV ZIZMOR TRIVY GITLEAKS OSV; do echo "--SKIP_${s}_SCAN=false"; done
        echo "--LICENSES_ALLOWLIST=default"
        for kv in "$@"; do echo "--$kv"; done
    } > "$TMP/flags"
}

scan() { run bash "$RUN_SH" "$TMP/flags" /action "$TMP/src" --secret GH_TOKEN; }

@test "all scanners pass: one +scan call, every SARIF, success" {
    scan
    [ "$status" -eq 0 ]
    [ "$(wc -l < "$TMP/log")" -eq 1 ]
    for t in $ALL; do [ -f "$TMP/reports/$t.sarif" ]; done
}

@test "one scanner fails: the others' SARIF survives and the run fails naming it" {
    STUB_FAIL=zizmor scan
    [ "$status" -ne 0 ]
    [[ "$output" == *"zizmor"* ]]
    [ ! -f "$TMP/reports/zizmor.sarif" ]
    for t in opengrep scorecard checkov trivy gitleaks osv; do [ -f "$TMP/reports/$t.sarif" ]; done
}

@test "two scanners fail: both named" {
    STUB_FAIL="trivy osv" scan
    [ "$status" -ne 0 ]
    [[ "$output" == *"trivy"* ]]
    [[ "$output" == *"osv"* ]]
    [ -f "$TMP/reports/gitleaks.sarif" ]
}

@test "the retry skips scanners turned off" {
    flags SKIP_CHECKOV_SCAN=true
    STUB_FAIL=zizmor scan
    run grep -q '+checkov' "$TMP/log"
    [ "$status" -eq 1 ]
    grep -q '+opengrep' "$TMP/log"
}

@test "each target gets its own args, earth options and the source dir" {
    STUB_FAIL=zizmor scan
    grep '+scorecard' "$TMP/log" | grep -q -- '--SCORECARD_CHECKS=Pinned-Dependencies'
    grep '+osv' "$TMP/log" | grep -q -- '--LICENSES_ALLOWLIST=default'
    grep '+trivy' "$TMP/log" | grep -q -- "--secret GH_TOKEN /action+trivy --USER_SOURCE_DIR=$TMP/src"
    run grep -q -- '+trivy.*--LICENSES_ALLOWLIST' "$TMP/log"
    [ "$status" -eq 1 ]
}
