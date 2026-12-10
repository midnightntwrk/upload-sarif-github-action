# Changelog

All notable changes to this project will be documented in this file.

The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **A failed gate links to the fixing guide.** The gate's log line,
  the `::error::` annotation and the job summary all point at
  `AGENTS.md#fixing-a-failed-scan`: one table of how each kind of
  finding is fixed, how one is excused when it must be, and the
  three that never are (a committed secret, a `MAL-*` package, a
  known-vulnerable action). Written for whoever is about to make
  the build green, agent or person. The suite checks the anchor
  exists and that the guide names every tool and rule

- **Dependency licences are findings.** osv-scanner now reports
  every package's licence (deps.dev's) and `scripts/osv.jq`
  checks it against `licenses_allowlist`: a package outside the
  list is a HIGH `license-violation`, one deps.dev cannot license
  a LOW `license-unknown` (public-registry packages only). The
  default list, `scripts/license-allowlist.txt`, is what an
  Apache-2.0 project may depend on, after the ASF third-party
  licence policy, plus LGPL (linked, not modified) and
  polkadot-sdk's `GPL-3.0-or-later WITH Classpath-exception-2.0`.
  SPDX expressions are evaluated in `scripts/spdx.jq` - OR, AND, WITH, parentheses, legacy
  spellings - because osv-scanner's own allowlist rejects any
  `WITH` form and never matches one against its base. Dev-only
  packages are skipped where the lockfile marks them; optional
  ones ship, so they are checked, read from `package-lock.json`'s
  own flags because osv-scanner's groups cannot tell an optional
  dependency of a dev dependency from a `devOptional` one.
  A namesake (path or other-registry crate, an npm package a
  `package-lock.json` did not resolve from the public registry)
  is never judged; a package excused with `license.ignore` is
  listed as a suppressed `license-excused`; a package-lock with
  no public-registry package at all gets a `license-unchecked`
  note.
  `none` turns the rules off. Across 64 midnightntwrk
  repositories the default flags 336 violations, almost all
  `@subsquid/*` (GPL-3.0-or-later) and `@substrate/connect`
  (GPL-3.0-only) under compact-js and polkadot-js

- **Yanked and deprecated packages are findings.** osv-scanner
  now runs with `--x-flag-deprecated-packages`, and a version the
  registry has withdrawn - yanked on crates.io or PyPI,
  deprecated or unpublished on npm - is reported as
  `deprecated-package` at MEDIUM, on the lockfile line that names
  it. A yank usually follows a defect found before any advisory
  was filed, so nothing else here could name it. Only a crate
  `Cargo.lock` sources from crates.io is reported, not a git,
  path or other-registry crate sharing a yanked release's name
  and version. Excuse a deliberate pin
  with `[[PackageOverrides]]` in `osv-scanner.toml`
- **osv-scanner's SARIF is written here, from its JSON report.**
  Upstream's `--format sarif` drops a deprecated package that has
  no vulnerability (google/osv-scanner#3164). `scripts/osv.jq`
  now produces the SARIF from `--format json` with the same rule
  ids, messages and scores as upstream, so existing code-scanning
  alerts keep their identity; a RUSTSEC+GHSA pair that upstream
  reported twice is reported once. One scan, not two

- **zizmor runs online, always.** Its `known-vulnerable-actions`
  audit is the only check here on the actions a workflow `uses:` -
  `tj-actions/changed-files@v35` passed every other scanner. Uses
  `github_token`, default `github.token`, as an earth secret read
  by `+zizmor` only. No offline switch: a missing token fails the
  scan. Adds about 2s
- **No apt in any scanner image.** The CA bundle comes from the
  digest-pinned curl image and jq is a pinned, attested static
  binary (1.8.2, also used by `+test`). apt installed whatever the
  mirror served that day and was the slowest step: scorecard spent
  41s of 53s in it. scorecard no longer pulls in git or perl
- **osv-scanner v2.7.0 runs as a seventh scanner.** It overlaps
  trivy on CVEs, but its reason to be here is OSV's `MAL-*`
  malicious-packages feed, which trivy does not carry: a
  lockfile naming a known-malicious package now fails at every
  `fail_severity`, like a committed secret. CVEs are banded by
  CVSS. Rust call analysis stays off because it runs the
  scanned repo's build scripts. A repo's `osv-scanner.toml` is
  honoured, the same file scorecard's `Vulnerabilities` check
  already reads. Skip it with `skip_osv_scan: true`

### Fixed

- **One failed scanner no longer empties the scan.** earth cancels
  every sibling target when one fails and exports no SARIF, so a
  single broken scanner left nothing to upload. A failed `+scan`
  now reruns each enabled scanner alone: the ones that work upload
  their SARIF, and the job still fails naming the one that did not
  (`scripts/run-scanners.sh`)

- **zizmor no longer fails on a `uses:` the token cannot read.** A
  private reusable workflow in another org is out of reach of a
  repo-scoped `GITHUB_TOKEN`, so zizmor's online audits died on it
  every run. zizmor now reruns with online audits off and the job
  warns, naming the repo; any other online failure is still fatal
  (`scripts/zizmor-run.sh`)

- **An osv.dev or deps.dev outage fails the scan instead of passing
  it empty.** osv-scanner only logs a failed lookup and exits 1
  ("found something") whenever anything else was found, so with any
  deprecated package an osv.dev outage left no CVE or `MAL-*`
  result and a green gate. The osv step now fails on that log line
  (`scripts/osv-enrichers.sh`), and the canary proves it against the
  pinned binary with each endpoint unreachable
- **An unreadable lockfile is a finding, not a silent gap.**
  osv-scanner logs a lockfile it cannot parse and scans the rest;
  each is now a MEDIUM `lockfile-unreadable` at that lockfile
- **No `deprecated-package` for an npm namesake.** A package a
  `package-lock.json` resolved from a private registry, git or a
  local path no longer inherits the public package's deprecation

- **`# nosemgrep` and `# checkov:skip=` now clear the gate.** Both
  scanners report a suppressed finding anyway, marked
  `suppressions: inSource` as SARIF asks; GitHub's Security tab
  honoured the mark and the gate did not, so the documented way to
  clear a false positive left the build red on every repo. Honoured
  per SARIF 3.35.3 (`rejected` and `underReview` still count), listed
  in the job summary rather than hidden, never for a gitleaks secret

### Changed

- **Scanners bumped to their latest releases, each checked against its
  publisher's signature or provenance before pinning:** trivy 0.76.2
  (security release: x/net and go-jose fixes in the binary), osv-scanner
  v2.7.1, scorecard 5.7.0 (both SLSA provenance), zizmor v1.33.1 (GitHub
  attestation; only collects inputs GitHub Actions would use), opengrep
  v2.1.0 (cosign; a native binary now, so its image gets the CA bundle and
  an `/etc/services` for https) and checkov 3.4.11 (PyPI Trusted
  Publishing). osv-scanner's display ids and fingerprints were re-checked
  against v2.7.1's own SARIF and are unchanged. `osv-scanner.toml` waivers
  use `effectiveUntil`; `ignoreUntil` still works but is deprecated in
  osv-scanner 2.7.1 and the scorecard that embeds it
- **BREAKING: licence checks are on by default.**
  `licenses_allowlist` defaults to `default`, a violation is HIGH
  and `fail_severity` defaults to `high`, so a repository with a
  dependency outside the list fails on upgrade. Excuse one package
  with `[[PackageOverrides]] license.ignore = true` and a reason,
  set a list of your own, or opt out with
  `licenses_allowlist: none`. An empty value now fails the scan
  instead of switching checks off. Ships as 2.0.0
- **`fail_severity` defaults to `high`, was `critical`.** A HIGH
  CVE in a lockfile, an opengrep `error` at medium confidence or
  a scorecard check scoring 0 now fails a repository that sets
  nothing. Only trivy and opengrep ever emit CRITICAL, so the old
  default gated two tools out of seven. Keep the old behaviour
  with `fail_severity: critical`
- **A scorecard check that scores 10 is not reported.**
  `no binaries found in the repo`, `0 existing vulnerabilities
  detected` and the like no longer appear as `NOTE` rows. 8 or 9
  still reports, as does an inconclusive -1. Scorecard's own
  `--policy` `minScore: 10` does the same but needs its
  experimental SARIF writer, which sets no `level`
- **opengrep v1.32.0, trivy 0.76.1, zizmor v1.31.1, scorecard
  5.6.0, checkov 3.3.30, pip-tools 7.6.2, codeql-action v4.39.1,
  upload-artifact v7.0.2.** Each binary checked against its
  upstream signature (cosign / SLSA / GitHub attestation) before
  its hash was pinned. The re-resolved lock clears certifi
  GHSA-6q48-6c7w-9gw2, gitpython CVE-2026-114145 and the aiohttp
  3.14.4 fixes. Renovate's `checkov<3.2.532` hold is gone; 3.3.10
  already lifted the cap it was there for
- **checkov 3.2.531 -> 3.3.19.** 3.3.10 widened the `aiohttp<3.14`
  cap that had held it back. It adds `ecdsa`, whose Minerva CVE has
  no fix; `.trivyignore` waives it until 2026-12-31. `asteval` stays
  at 1.0.6, because checkov pins it exactly
- **opengrep v1.30.0, trivy 0.74.0, zizmor v1.30.1, earthbuild
  v0.8.19.**
- **`+checkov-requirements` runs again.** pip 26.2 broke
  pip-tools 7.6.0; 7.6.1 supports it
- **A scorecard check that passed is `NOTE`, not `LOW`.** A score
  of 8 or better means the check found nothing wrong, yet
  `LOW  License  README.md  license file detected` sat in the
  same column as things to fix, and eight passes read as eight
  findings. `NOTE` ranks 0: still listed in the summary, never
  gated at any threshold
- **A scanned repository's `.checkov.yml` is honoured instead of
  being overwritten.** The action used to copy its own config to
  `/src/.checkov.yml`, over the top of the repository's, and pass
  that to `--config-file` - which sets rather than merges. A
  repository therefore had no lever at all, fatal for JSON, which
  takes no `# checkov:skip=` comment. The two are now merged: list
  values union so the action's entries survive, scalars are the
  repository's to set, and `output`, `soft-fail` and
  `download-external-modules` stay pinned because the pipeline
  depends on them
- **checkov no longer scans for secrets.** That is gitleaks' job,
  and unlike checkov it honours a repository's own config.
  `CKV_SECRET_*` is a bare entropy heuristic that fires on any
  high-entropy literal - public keys and hashes in a chain spec,
  for instance - with no way for the repository to suppress it
- **Severities are recalibrated per tool onto one ladder, with
  `CRITICAL` at the top.** `INFO 0 · LOW 1 · MEDIUM 2 · HIGH 3
  · CRITICAL 4`. SARIF `level` is a reporting level, not an
  impact, and it stops at `error` - read straight through,
  every tool that speaks only `level` was capped below
  `CRITICAL` and the default threshold gated almost nothing.
  A severity the tool *states* is now used as-is; only a bare
  `level` is calibrated. `ERROR` is no longer a severity, but
  stays accepted as a `fail_severity` value meaning `high`
- **This is a large behaviour change at the default
  threshold.** opengrep `error` at high confidence and every
  zizmor `error` now reach `CRITICAL`, so repositories that
  saw nothing gated at `fail_severity: critical` will see a
  great deal. Measured on one real repository's workflows:
  0 blocking before, 71 after. Set `fail_severity` explicitly,
  or enable `differential_gate`, before taking this
- Scorecard's checks are now an enumerated `--checks` allowlist
  (there is no exclude counterpart), dropping `SAST`, `Fuzzing`
  and `Packaging`. This action is the static analyser, so a
  failing SAST score states something untrue; Fuzzing scores a
  practice it cannot observe; and Packaging greps for known
  publish commands, so a tag-only action release reads as no
  packaging at all. All three blocked builds
- Trivy's `Link: [<id>](<url>)` message tail is stripped - it
  repeats the rule id that is already its own column, and
  messages are truncated, so it was costing the package and
  fixed-version at the head
- Upgraded the scanners: opengrep 1.16.5 -> 1.26.0, scorecard
  5.4.0 -> 5.5.0, trivy 0.72.0 -> 0.73.0, zizmor 1.24.1 -> 1.29.0,
  checkov 3.2.510 -> 3.2.531, pip-tools 7.4.1 -> 7.6.0, and the
  curl/ubuntu/python base images. gitleaks, bats and earthbuild
  were already current
- **checkov is held below 3.2.532** - that release caps
  `aiohttp<3.14.0`, and all 14 of aiohttp's open CVEs are fixed
  only in 3.14.x with no backport. Taking it pins a security
  scanner to a dead dependency line; trivy and scorecard both
  flag the result. Renovate is capped to match, with the reason
  inline, so it surfaces as blocked rather than as silence
- Renovate now sees the `Earthfile`. It previously matched no
  manager at all, so every pin in it was unmanaged. Policy comes
  from the org preset `midnightntwrk/renovate-config`, whose
  `:earthfile` opt-in supplies both the native `dockerfile`
  manager (tag *and* digest) and the `ARG *_VERSION` manager.
  Only three repo-specific rules stay local: the checkov hold,
  `action.yml`'s earthbuild pin, and the notes warning that a
  bump leaves a stale `sha256` or an unresolved
  `requirements.txt`

- **A committed secret now fails the build at every
  `fail_severity`, including the `critical` default.** gitleaks
  assigns no severity, so its findings are stamped `CRITICAL`
  before the gate sees them - a leaked credential is not a
  point on a severity scale. Potentially breaking for repos
  containing flagged fixtures: the failure prints both
  exclusion mechanisms and the exact `.gitleaksignore`
  fingerprint to paste
- Removed Checkmarx integration
  (BYOR upload, checkmarx-scan, checkmarx-scan-public)
- Made scan action (OpenGrep, KICS, Trivy, Scorecard)
  the root action
- Consolidated examples into a single scan workflow

### Fixed

- **A mirror mid-sync no longer fails every scanner.** The apt
  retry loop covered `apt-get update` but not `install`, so a 404
  on a package the mirror had just superseded failed the `+scan`
  build outright and no scanner produced SARIF. Update and install
  now retry together (`APT_INSTALL` in the `Earthfile`).

- **A zero-length SARIF file reported a clean scan.** `jq`
  exits 0 on empty input and prints nothing, so the count
  arithmetic errored to stderr, left the total at zero and the
  run exited 0 - a scanner killed part-way, a full disk or a
  half-written artifact all landed here. Worse on a pull
  request: an undercount on the *head* scan passes the
  differential gate. Now exit 2, like any other unusable
  report. Found by edge-case testing, not in the wild
- **A Trivy `CRITICAL` CVE could not fail the build at the
  `critical` default.** SARIF `level` is a four-value enum
  topping out at `error`, so Trivy renders CRITICAL and HIGH
  alike as `level: error`; read through `level` a CRITICAL CVE
  resolved to `ERROR`, which ranks below `CRITICAL`. Verified
  against real output: 7 CRITICAL CVEs, count 0, exit 0.
  Severity now prefers a severity named in the rule's
  `properties.tags`, which is where Trivy puts its own scale.
  Pre-existing, not new in the previous release.
  **Also raises the count at `fail_severity: medium`**: Trivy
  MEDIUM carries `level: warning`, so it had never counted at
  its own threshold either (16 findings to 24 on the same
  scan). Trivy is the only scanner here that tags this way -
  opengrep, zizmor, checkov and scorecard carry no severity
  tag, and their verdicts are unchanged at every threshold
- Scanner output is no longer drowned in progress redraws.
  Trivy's ~100 MiB vulnerability-DB download and dpkg's
  `Reading database ... N%` are carriage-return animations, and
  earth turns every `\r` into a log line, so one fetch became
  thousands. `trivy --no-progress` (not `--quiet`, which also
  hides which DB version was used) and
  `apt-get -qq -o Dpkg::Use-Pty=0`
- `+checkov-requirements` had never worked: it installed
  pip-tools with `--no-deps`, so `pip-compile` died on a missing
  `click` the moment anyone ran it. The pin closure is now a
  committed `pip-tools-requirements.txt`, generated by
  `+pip-tools-requirements`, and still fully hash-checked. pip
  itself is pinned to the base image's own version - pip-tools
  reaches into pip internals and dies on pip 26.2
- Renovate's `action.yml` manager captured the surrounding
  quotes, so `earthbuild_version` extracted as `"v0.8.17"` -
  not a version it could bump, so it had quietly never been
  updated
- gitleaks scanned `/src` rather than `.`, which broke three
  things at once: the repository's own `.gitleaks.toml` was
  never loaded, so path allowlists were silently ignored;
  reported paths and `.gitleaksignore` fingerprints came out
  as `/src/...`, which no contributor could guess; and the
  SARIF `uri` was an absolute container path that GitHub's
  Security tab cannot map to a file in the repo
- The differential gate's base scan needed `--no-cache`.
  `+user-source` stages the tree with `LOCALLY`, so its
  contents are not part of the scanner targets' cache key -
  the second scan in a job was served the first one's SARIF,
  making the counts always equal, blocking every PR, and
  looking exactly like correct policy
- Severity-less results were ignored by the gate, so **no
  gitleaks finding could fail a build at any threshold** - a
  committed private key scanned clean. Severity now resolves
  as `result.level`, `properties.severity`, the rule default,
  then `warning` (SARIF 3.27.10). No behaviour change at
  `critical`/`high`/`medium`, which all outrank `warning`
- Unmapped severities (Trivy `UNKNOWN`, SARIF `none`) aborted
  the gate: `${SEVERITY_MAP[$sev]}` under `set -u` is an
  unbound-variable error. Now warned and skipped
- No SARIF files exited 0 - `jq`'s failure inside a process
  substitution never propagated - so a misnamed reports
  directory passed CI silently. Bad invocations now exit 2
  and write no count, so they cannot read as a clean scan
- Findings without `locations` shifted their message into the
  file column; fields are now unit-separated, since tab is
  IFS whitespace and `read` collapses runs of it
- Scan the caller's workspace instead of the action's own
  checkout: `user-source` now stages `USER_SOURCE_DIR`
  (passed as `$GITHUB_WORKSPACE` by `action.yml`), since
  `LOCALLY` executes in the Earthfile's directory rather
  than the invoker's cwd
- Update OpenGrep to v1.14.1 to fix Clojure rule parse
  error ([#46][i46])
- Fix fail-on-severity script path to use
  `${{ github.action_path }}` for correct resolution
  in composite actions

### Added

- **README: how to exclude an expected finding, per scanner.**
  One table plus a worked example for each of the six, with
  the two that can express a *temporary* exception called out
  — trivy's `exp:` date and `osv-scanner.toml`'s
  `ignoreUntil`. Documents the mechanisms as measured, not as
  advertised: `.trivyignore.yaml` is not auto-discovered by
  trivy so the plain form is the only one that works here;
  `.semgrepignore` replaces opengrep's built-in ignore list
  rather than adding to it; scorecard's `Vulnerabilities` is
  its only suppressible check, and its `10 - findings` score
  means 25 findings need 16 ignored before the check drops off
  HIGH. Also states the thing that wastes the most time: the
  gate counts SARIF before upload, so dismissing an alert in
  the Security tab does not unblock CI
- **A job summary.** Every run now renders its findings to
  `$GITHUB_STEP_SUMMARY`: verdict and a per-scanner table
  unfolded, every finding behind `<details>`. It needs no
  permissions - it writes a file rather than calling an API -
  so it reaches the three populations that previously got
  nothing: fork pull requests, where `security-events: write`
  is not granted and the Security-tab upload silently fails;
  private repositories without GHAS, which got a zip of raw
  SARIF; and any consumer unwilling to grant a token. The
  table's `all severities` column is deliberate - a scanner
  showing `0 | -` produced nothing at all, which is what a
  silently broken scanner looks like. Rendered from
  `scripts/severity.jq`, the same program the gate counts
  with, so the summary cannot report a severity the gate
  disagreed with
- `tests/canary.sh`: plants one known defect per scanner and
  asserts each is caught by name and at the expected severity,
  then that the summary reports it. A scanner that quietly
  stops working emits an empty report, which is
  indistinguishable from a clean repository - every other test
  here passes against a dead scanner
- `differential_gate` input: when the severity gate fails on
  a pull request, re-scan the target branch in the same job
  and pass if the PR strictly reduces the finding count. Lets
  two PRs that each fix one of two outstanding vulnerabilities
  land independently, instead of requiring a combined PR.
  Unrelated PRs stay blocked while findings are outstanding —
  the count must go down, not merely stay level. Off by
  default; `pull_request` events only
- `bats` test suites and an `earth +test` target: 64 unit
  tests over SARIF fixtures and a scratch git repo, no
  network or scanners needed. bats is hash-pinned in the
  Earthfile like every other tool, so `earth +test` needs
  nothing installed locally
- `tests/integration-differential.sh`: end-to-end test of the
  gate against a real gitleaks scan of two trees differing by
  one secret, asserting the scanner fires before comparing
  counts
- `scripts/severity.jq`: severity resolution as a standalone
  jq program, following the existing `scorecard.jq` pattern,
  runnable and testable on its own
- `scripts/materialise-base.sh`: base-tree checkout extracted
  from `action.yml` so it can be tested outside a PR event
- CI jobs for shellcheck, unit tests and the integration test
- Trivy vulnerability scanner re-enabled as a hash-pinned
  binary release inside its own container (the previously
  disabled aquasecurity GitHub action is not used)
- gitleaks secret scanner (working-tree scan, SARIF output)
- `skip_<scanner>_scan` inputs to skip any individual
  scanner (opengrep, scorecard, checkov, zizmor, trivy,
  gitleaks)
- zizmor scanner for GitHub Actions workflows and composite
  actions, run in offline mode inside its own container so
  it never sees the runner's `GITHUB_TOKEN`
- Scan action using open source scanners
  (OpenGrep, KICS, Trivy, Scorecard)
- Severity threshold to fail CI on private repos
- SARIF upload to GitHub Security (public repos)
  or as artifacts (private repos)

[i46]: https://github.com/midnightntwrk/upload-sarif-github-action/issues/46
