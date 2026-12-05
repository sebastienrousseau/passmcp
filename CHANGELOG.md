<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Changelog

All notable changes to passmcp are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions are
[Semantic Versioning](https://semver.org/) shaped.

**Versions increment by 0.0.1 a release, whatever the release contains.**
The sequence runs `v0.0.1`, `v0.0.2`, … and reaches `v0.1.0` only after
`v0.0.999`. A new transport, a new output format or a new phase is still a
patch bump. The slow climb is deliberate: it lets maturity be earned over
many releases rather than declared, and a version number is not where this
project announces that a change felt big.

## [Unreleased]

## [0.0.11] - 2026-12-03

### Added

- **ClusterFuzzLite fuzzes every pull request.** The 13 native Go fuzz
  targets `make fuzz` runs are built with libFuzzer and AddressSanitizer
  (`.clusterfuzzlite/`) and fuzzed for five minutes per pull request
  (`cflite_pr.yml`). The actions and the OSS-Fuzz builder image are
  pinned and listed in `SBOM.md`.

- **Four checks for MCP `2026-07-28` rules that had none**, taking the
  inventory to 143. `protocol.meta_required` sends a request whose
  `_meta` lacks `clientCapabilities` and expects `-32602` with HTTP 400.
  `protocol.result_type` requires `resultType` on every result and fails
  a value no client recognises. `catalog.tools.names` warns on tool names
  outside 1-128 characters of `A-Z a-z 0-9 _ - .`. `discovery.as.iss`
  warns when the authorization server does not advertise RFC 9207 `iss`,
  the defence against mix-up attacks. Each carries remediation and
  SOC 2, ISO 27001 and GDPR mappings.

### Changed

- **Require `satellion.com/passmcp-reporting` v0.0.11**, the family's
  release that tags first, with `SBOM.md` updated to match. Its verifier
  packages are unchanged from v0.0.10.
- **`protocol.deprecated_features` asks for every method `2026-07-28`
  removed**: `logging/setLevel`, `resources/subscribe` and
  `resources/unsubscribe` as well as `initialize` and `ping`.
- **`discovery.registration` warns when dynamic client registration is
  the only path**, as `2026-07-28` deprecates it in favour of Client ID
  Metadata Documents. Offered beside CIMD it still passes.
- **The embedded web shell is built with ssg 0.0.77.**
- Dependencies: `golang.org/x/sys` v0.50.0, the `tools` module group and
  ten GitHub Actions, from Dependabot (#60, #62, #64); `bubbletea`
  v1.3.11, `bubbles` v1.0.1 and `lipgloss` v1.1.1 (#70, #71, #72).
- **The maintainer's GitHub noreply address replaces the personal one**
  in licence headers, package metadata (`CITATION.cff`, `REUSE.toml`,
  the deb and rpm maintainer field) and the generators that write
  headers. Conduct reports go through GitHub private vulnerability
  reporting instead of an inbox.

### Fixed

- **OAuth-protected `2026-07-28` servers can be diagnosed.** The revision
  was settled with one credential-free request, which a protected server
  answers 401, so passmcp fell back to `initialize` and the run stopped at
  the handshake. A challenge now defers the decision until the auth phase
  holds a token. The probes on the credential-free transport
  (`auth.unauthenticated_tools`, `auth.rejects_garbage`,
  `auth.wrong_audience`) now speak the server's revision too: before, a
  conformant `2026-07-28` server refused them as malformed, which hid an
  open catalogue or an accepted bad token.
- **`resilience.stateless` runs on protected servers.** Its two fresh
  connections carried no credentials, so a server requiring a token
  refused the first request and the check was skipped. Both now carry the
  operator's credentials.
- **The RFC 9207 `iss` on an authorization redirect is compared
  exactly.** A trailing slash was trimmed from both sides first, which
  the specification forbids and which let a second issuer pass as the
  first.
- **Dynamic client registration sends `application_type`**: `native` for
  loopback or private-scheme redirect URIs, `web` otherwise, as
  `2026-07-28` requires. `auth.ClientMetadata` gains `ApplicationType`.
- **`SBOM.md` records `golang.org/x/sys` v0.50.0**, matching `go.mod`.
- **The family table no longer calls the six SDKs unreleased.** Each of
  `passmcp-sdk-go`, `-python`, `-java`, `-cpp`, `-typescript` and `-rust`
  has carried a `v0.0.10` tag and GitHub release since 2026-11-13, but its
  purpose in `internal/ecosystem` still ended "(not yet released)", and
  `make ecosystem` copied that into the README. A test now fails when a
  released row says otherwise.

### Security

- **Go 1.26.11 is the minimum toolchain**, from 1.26.9. The `go`
  directive moves so no build resolves a standard library affected by
  GO-2026-6809 (`crypto/x509`, fixed in 1.26.10) or GO-2026-6859
  (`net/http`, fixed in 1.26.11). govulncheck reported both as reachable
  from this module under 1.26.9.

## [0.0.10] - 2026-11-13

### Added

- **Registered six Apache-2.0 MCP SDK satellites in the family manifest**
  (`passmcp-sdk-go`, `passmcp-sdk-python`, `passmcp-sdk-java`,
  `passmcp-sdk-cpp`, `passmcp-sdk-typescript`, and `passmcp-sdk-rust`) at
  `Status: Released` with `Lockstep: true`, together with
  [ADR 0013](docs/adr/0013-language-sdks-are-apache-satellites.md) defining
  their shared conformance (`2025-06-18` through `2026-07-28`, SEP-2164,
  SEP-2549, `server/discover`, read-only defaults) and offline `in-toto`
  attestation verification contract.

### Changed

- **Require `satellion.com/passmcp-reporting` v0.0.10**, the family's
  release that tags first, with `SBOM.md` and the 15-repository family
  manifest updated to match.

### Fixed

- **`catalog.toxic_combination` excludes closed-world bundled-fixture readers.**
  Tools marked `readOnlyHint: true` and `openWorldHint: false` whose schema
  carries no path, file, or URL parameter and whose description explicitly
  states bundled/in-package fixtures (`bundled`, `built-in`, `in-package`,
  `preloaded`) no longer count as arbitrary untrusted-content readers.
- **`catalog.tools.annotation_honesty` accepts read-only inspection and
  simulation `run_*` / `execute_*` tools** (`run_readiness_check`,
  `run_sandbox_scenario`, `execute_query`) while continuing to fail mutating
  command, script, and migration tools (`run_command`, `run_migration`,
  `execute_script`), and `catalog.tools.idempotency` pluralizes `"N tools are"`
  instead of `"N tool iss"`.
- **`telemetry.Redactor.KeepIdentifier` preserves server and catalogue names
  from personal-data self-masking.** Protocol identifiers (`serverInfo.name`
  and listed tool, resource, template, and prompt names) are kept out of field
  PII registration even when echoed under `"name"` in `resources/read` or
  `tools/call` responses, while credential secrets registered via `Add` still
  mask unconditionally.

## [0.0.9] - 2026-11-12

### Added

- **`protocol.unknown_resource` checks SEP-2164 missing-resource errors
  (139 checks in all).** When `capabilities.resources` is declared,
  passmcp reads a non-existent resource URI (`passmcp://no-such-resource`)
  and verifies the server refuses it with JSON-RPC `-32602` (`Invalid
  params`) and `error.data.uri` on `2026-07-28` (warning on retired
  `-32002` or a missing `data.uri`), or `-32002`/`-32602` on earlier
  revisions. Servers that do not declare `resources` skip the check.
- **`Client.ListResourcesWithHints` and `Client.ListPromptsWithHints`**,
  plus a migration and comparison guide for
  `@modelcontextprotocol/conformance` (`docs/migrating/from-mcp-conformance.md`
  and `docs/COMPARISON.md`).

### Changed

- **`catalog.cache_hints` validates SEP-2549 across all declared list
  endpoints.** On `2026-07-28`, `ttlMs` (integer `>= 0`) and `cacheScope`
  (`"public"` or `"private"`) are required on complete list responses
  rather than optional: negative `ttlMs` or an unknown `cacheScope` fails,
  incomplete or missing hints warn, and `resources/list` and `prompts/list`
  are inspected alongside `tools/list` without penalizing undeclared
  capabilities.
- **Require `satellion.com/passmcp-reporting` v0.0.9**, the family's
  release that tags first, with `SBOM.md` updated to match (alongside
  `go.yaml.in/yaml/v3` v3.0.6 and `github.com/spf13/pflag` v1.1.0).

### Fixed

- **Capability gating on `protocol.invalid_params`,
  `protocol.unknown_tool`, and stateless `firstContact`.** Servers that do
  not declare `capabilities.tools` now skip the two `tools/call` protocol
  probes instead of passing `protocol.unknown_tool` on `-32601 Method not
  found` (ADR-0002), and stateless first contact selects a list RPC the
  server actually declared rather than hardcoding `tools/list`.
- **The egress proxy answers `502 Bad Gateway` immediately for RFC 6761
  `.invalid` hosts** after recording and scanning the request, so stub
  resolvers that forward `.invalid` upstream cannot stall fault-injection
  fixtures past caller timeouts.

## [0.0.8] - 2026-10-18

### Added

- **`--html-assets` writes the HTML report for a strict
  Content-Security-Policy.** satellion.com serves the sample report under
  a policy with `style-src 'self'` and no `'unsafe-inline'`, and the
  report carries its stylesheet in an inline `<style>`, so the page
  rendered unstyled. With `--report-dir DIR --html-assets`, passmcp writes
  the stylesheet to `DIR/report.css`, and both `report.html` and the
  `--output html` page on stdout link it instead of inlining it. The
  report has no script, style attribute or event handler in either form.
  Without `--report-dir` the flag is refused, because the page would link
  a file nobody wrote. The default single-file report is unchanged, and
  `--retain` treats `report.css` as one of passmcp's own files.
  `scripts/samplereport` passes the flag, so the sample a site builds from
  a release links its stylesheet. Checked by serving the sample with
  satellion.com's header and loading it in headless Chrome: 1 CSP
  violation (`style-src-elem`, inline) and an unstyled page before, 0 and
  the styled page with the flag.

### Changed

- **Require `satellion.com/passmcp-reporting` v0.0.8**, the family's
  release that tags first, with `SBOM.md` updated to match.

### Fixed

- **SUPPORT.md and the issue chooser no longer send questions to GitHub
  Discussions**, which are not enabled on this repository; a question is
  a GitHub issue, blank when no template fits.

- **`--retain` deletes old OCSF files too.** `report.ocsf.json` is written
  to every report directory but was missing from the list of passmcp's own
  files that the retention sweep ages out, so it was kept forever. A test
  now fails if the report directory gains a file the sweep does not know.

- **The Nix flake builds.** `nix run` and `nix profile install`, which the
  README offers, failed at 0.0.7: `vendorHash` was a placeholder, no
  `flake.lock` was committed, and nixpkgs' default Go (1.26.8 at the
  locked revision) is older than the 1.26.9 `go.mod` requires. The flake
  now builds with nixpkgs' `go_1_27` (1.27.2, the release image's
  toolchain) in the package, its manpage step and the dev shell, carries
  the vendor hash `nix build` reported, and commits the lock `nix flake
  lock` wrote. The package's check skips the two tests that need a
  module-mode build, which CI still runs. Checked in a `nixos/nix`
  container on Linux arm64: `nix build`, `nix run .#default -- version`
  (passmcp 0.0.7, with manpages and completions installed), `nix develop`
  (go1.27.2) and `nix flake check`.
- **Two stdio tests no longer depend on `sed` in the shell's default
  PATH.** `TestStdioEnvIsPassedWhenGiven` and
  `TestStdioExplicitEmptyEnvIsHonoured` start a stub server with no PATH,
  and its script used `sed`, which a Nix build sandbox does not have
  there; the id is now read with shell parameter expansion.
- **The family table describes passmcp-registry and passmcp-census as they
  are.** Both read as published (a "signed public scorecard", "the
  published reliability census"), but neither has published a run or an
  edition yet, as their own READMEs say. The rows in `internal/ecosystem`,
  and so `docs/ecosystem.md`, the README table and `ecosystem.json`, now
  say so.
- **The README no longer says passmcp-lsp and passmcp-census have no
  tag.** Both are tagged through 0.0.7.
- **Homebrew installs a cask, not a formula.** The README,
  `docs/getting-started.md` and `docs/packaging.md` said formula;
  goreleaser has published a cask, with macOS and Linux archives, since
  `brews:` was deprecated.

## [0.0.7] - 2026-10-16

### Fixed

- **A stdio server that ignores a truncated line is no longer failed.**
  `protocol.malformed_json` scored that silence as a failure, which on
  its own turned the verdict to "Not ready for agents". rmcp and the
  TypeScript and Python SDKs all drop an unparsable line on a pipe
  rather than reply, because a reply can start an error storm with a
  peer that echoes stray output
  ([rust-sdk#938](https://github.com/modelcontextprotocol/rust-sdk/issues/938)).
  Over stdio the check now reports it as info. HTTP is unchanged.
- **`protocol.deprecated_features` asks for `initialize` as a handshake.**
  It sent `initialize` in the stateless dialect, which a server serving
  both generations correctly refuses, and then warned that the server
  declares handshake revisions it does not serve. It now sends the
  request a client that negotiated down would send: the newest declared
  handshake revision, with no `_meta`, protocol-version header or
  session. Found against noyalib-mcp 0.0.58, which serves 2025-11-25
  and 2025-06-18 on both transports.

- **passmcp builds on 32-bit Linux and the library builds for wasm.**
  `internal/canary` failed to compile on `linux/386` and `linux/arm`
  (the access time is an `int32` there), and the stdio process-group
  adapter was tagged `!windows`, which took in `js`, `wasip1` and
  `plan9`. A new `make cross` target and CI job cross-compile the
  platforms the test matrix does not run.
- **Windows: a forced stop ends the server's whole process tree.** The
  server joins a kill-on-close Job Object, so `cmd /c npx …` no longer
  leaves `node.exe` running, and a forced stop no longer sends a SIGTERM
  Windows cannot deliver and then waits two seconds for nothing. The
  child's default environment also carries the Windows home variables
  (`USERPROFILE`, `APPDATA`, `LOCALAPPDATA` and the rest).
- **No home directory no longer means a relative path.** The token store
  refuses to write instead of creating `.config/passmcp/` in the working
  directory, and the optional config file is skipped rather than read
  from there; a run with flags alone still works.
- **`NO_COLOR` is honoured,** and the text report no longer forces
  24-bit colour onto terminals that do not support it.
- **`discover` keeps commas inside JSONC strings.** Its own comment
  stripper removed `,]` and `,}` inside string values; it now uses
  `clientconf`'s.
- **Truncated text is cut on a character boundary,** so a long name or
  description in a report no longer ends in a broken UTF-8 sequence.
- **HAR `serverIPAddress` is right for IPv6** (it was `[`), and `~` is
  shown only for paths actually under the home directory.
- **Redacted JSON evidence keeps its numbers and markup.** Large
  integers kept their digits and `<`, `>`, `&` are no longer escaped.

### Changed

- **Require `satellion.com/passmcp-reporting` v0.0.7**, the family's
  release that tags first, with `SBOM.md` updated to match.
- **Bump `golang.org/x/sys` to v0.49.0**, with `SBOM.md` updated to
  match ([#40](https://github.com/sebastienrousseau/passmcp/pull/40)).
- **Bump the `tools` module group**: `golang.org/x/mod` 0.42.0,
  `x/sync` 0.24.0, `x/sys` 0.49.0, `x/tools` 0.51.0 and `x/telemetry`
  ([#41](https://github.com/sebastienrousseau/passmcp/pull/41)).
- **Bump the GitHub Actions group**: `actions/upload-artifact` 7.0.2,
  `actions/download-artifact` 8.0.2 and `github/codeql-action` 4.38.3
  ([#42](https://github.com/sebastienrousseau/passmcp/pull/42)).
- **The complexity baseline shrinks from 90 offenders to 84.**
  `readToken68` drops two branches that returned what its final `return`
  already did ([#36](https://github.com/sebastienrousseau/passmcp/issues/36)),
  the OCSF sender chooses its HTTP client, and refuses redirects, in
  its own method
  ([#37](https://github.com/sebastienrousseau/passmcp/issues/37)), and
  the stdio case of `connectWithCreds` moves into `connectStdio`, now
  covered by a test against a re-executed fake server
  ([#35](https://github.com/sebastienrousseau/passmcp/issues/35)).
  The audit fixes below take `admit`, `New` and `StartStdio` under every
  ceiling and shrink `recorder.go`, `server.go`, `probe.go` and
  `render_text.go`. Behaviour is unchanged except where listed.

- **Redaction and recording do less work per exchange.** The redactor
  finds which secrets occur in one pass before replacing them (8 ms
  instead of 67 ms for 1000 secrets on 64 KiB), each response body is
  decoded once rather than three times, retained events are a ring
  rather than a slice copied on every event, and stdio and SSE reads
  copy each message once. Output is unchanged; a fuzz target compares
  the new redactor with the old algorithm.
- **Release archives, packages and the container image carry
  `THIRD_PARTY_NOTICES`**, generated at release time by
  `scripts/notices` from the modules each platform's binary links.
  `SBOM.md`'s statements about yaml, `x/sys`, `termenv` and the
  indirect dependencies are corrected.
- **`docs/architecture.md` describes the current package layout,**
  including `internal/engine`, through which every surface now runs.

### Security

- **Build with Go 1.26.9.** The `go` directive moves from 1.26.8, which
  `govulncheck` reports as reachable by twelve standard-library
  advisories in `net/http`, its HTTP/2 implementation, `net/textproto`,
  `crypto/tls` and `html/template` (GO-2026-6599 to GO-2026-6617), all
  fixed in 1.26.9. Release binaries are built with this toolchain.
- **`passmcp serve` no longer takes run settings it should not from a
  request** ([GHSA-pgc7-p53h-243q](https://github.com/sebastienrousseau/passmcp/security/advisories/GHSA-pgc7-p53h-243q)).
  A `client_config` server with a `command` was started by the catalog
  phase, so a request could run a program on the host: without
  authentication in `--public` mode, and without `--allow-stdio`
  locally. In `--public` mode every field other than credentials and
  target was also taken from the anonymous caller, including
  `insecure_allow_private_hosts`, `allow_destructive`, `tool_args`,
  unthrottled pacing, report directories and export endpoints. A public
  run is now built from the endpoint, phases, report format, the
  policy's narrowing lists and pacing no faster than the defaults, and
  a program is started only with `--allow-stdio` and never in public
  mode. Affects v0.0.1 to v0.0.6.
- **`serve` bounds and cancels its runs.** At most eight run at once
  (503 with `Retry-After` beyond that), an evicted run is cancelled,
  and stopping the server cancels what it started.
- **`serve --addr :PORT` needs `--allow-remote`.** An empty host listens
  on every interface and was treated as loopback.
- **Masking covers more.** Tool-output excerpts are masked before they
  are cut, so a secret split by the cut no longer leaks its prefix;
  `--header` values are registered as secrets by the same name rule the
  recorder masks by, which now includes `Proxy-Authorization` and
  password and auth headers; and the recorder masks every personal-data
  field the catalog check flags, from one shared list.

## [0.0.6] - 2026-10-12

### Changed

- **Dependabot bumps are no longer auto-merged into main.** The
  workflow that enabled auto-merge on low-risk Dependabot pull requests
  let them land on main directly, around the release branch. It now
  comments on each one with the open `feat/vX.Y.Z` branch to carry it
  into, and merges nothing.
- **`renderFlags` and `renderHelp` are under the complexity ceilings.**
  The flag table of the styled help is built by smaller functions, and
  both leave `.complexity-baseline`. The help output is byte-identical.
  ([#28](https://github.com/sebastienrousseau/passmcp/issues/28))
- **Bump `satellion.com/passmcp-reporting` to v0.0.6.** Incorporates SHA-512
  subject digest verification and updated security reviews.
- **Bump `anchore/sbom-action/download-syft` to 0.24.3.** ([#39](https://github.com/sebastienrousseau/passmcp/pull/39))

### Fixed

- **`passmcp explain` no longer waits for ever on a silent model API.**
  With no client of its own, the enrich package used
  `http.DefaultClient`, which has no timeout. It now abandons a request
  after 10 minutes without progress, through `transport.IdleTimeout`;
  a context deadline or a caller's client is still used as given.
  ([#29](https://github.com/sebastienrousseau/passmcp/issues/29))

## [0.0.5] — 2026-10-01

### Added

- **`ROADMAP.md`**: the maintainer's current intent for the next twelve
  months and the recorded non-goals, each linked to its decision record.
- **The security model argues its design.** `docs/security-model.md`
  shows how each of Saltzer and Schroeder's design principles is applied
  and how the CWEs that apply to passmcp are countered, with the code and
  the test behind each.
- **Reproducible builds are verified.** A rebuild of v0.0.4 for
  linux/amd64 matches the released binary bit for bit;
  `docs/packaging.md` gives the commands to repeat the check.
- **`make branchcover`** measures condition coverage with gobco and fails
  below 80%; the module is at 81.9%. `MODE=branch` measures branch
  coverage instead.
- **`make sbom-check`**, also run in CI, fails when `SBOM.md` disagrees
  with the direct requirements in `go.mod`.
- The README shows the OpenSSF Best Practices badge, and
  `CONTRIBUTING.md` describes how pull requests are reviewed.
- **Complexity ceilings at the portfolio's values.** Functions are held
  to cyclomatic complexity 10, cognitive complexity 15 and 60 lines, and
  files to 500 lines. The 100 older functions and files over a ceiling
  are listed in `.complexity-baseline`, which `make lint` and CI enforce
  and which may only shrink: a new offender, a worse one, or an
  improvement the file does not record fails the build.
- **`FuzzHeaderValue`** fuzzes the MCP parameter header encoder: every
  encoded value is a legal header value and decodes to its input. It
  runs with the other targets in `make fuzz` (#25).
- **The README's Troubleshooting messages are checked.** `make
  readme-check` fails when a message the table quotes no longer appears
  in the source. Two rows now quote the text passmcp prints: `the server
  rejected the resource indicator` and `unknown setting` (#26).

### Changed

- **passmcp requires passmcp-reporting v0.0.5**, the family's release;
  what its verifier accepts is unchanged.
- The Markdown report's headings, table headers and labels come from a
  message catalogue in `internal/report`, the groundwork for a report in
  another language. The output is byte for byte what it was (#24).
- **Every tool CI runs is pinned.** `gorelease` and `govulncheck` are
  pinned in `tools/go.mod`, which Dependabot watches; `make tools`
  builds them and `make vulncheck` runs the scan. `gorelease` was
  `@latest`. goreleaser is pinned at v2.18.2 instead of `~> v2`.
  `DEVELOPMENT.md` lists every pin and how it is bumped.
- One codespell configuration, `.codespellrc`, is read by CI and
  pre-commit alike, and it no longer allows a variant spelling of
  "unparsable" that two comments used.
- **`watch` events carry `latency_ms` on every pulse.** The field was
  omitted when it was zero, which a coarse clock (Windows' 15.6 ms tick)
  measures for a fast pulse, so an answered pulse could arrive with no
  latency at all. It is now present on every pulse, answered or failed,
  `0` included, and still absent from `settled` and `summary` events. A
  consumer that treated a missing `latency_ms` as zero sees the same
  values; one that treated it as "not timed" now gets the measurement.

- **A pass needs evidence, in code.** ADR-0002's rule was a convention:
  a check could return `pass` without making a request or citing
  anything. `check.done` now records such a finding as `info`, with a
  note in its detail, unless the check is a declared derived check (one
  that judges an earlier response in the same run, listed with where its
  evidence is in `internal/probe/evidence.go`). No check the test suite
  exercises changes status; the probe suite fails if one would.

- **`--rps` and `--concurrency` have maximums.** `check`, its sibling
  commands and `discover` refuse `--rps` above 100 (or not a number) and
  `--concurrency` above 64, with an error that names the limit. Zero and
  negative rates still switch the throttle off.

- **The complexity baseline shrinks from 100 offenders to 93.** The
  three longest files (`internal/report/remediation.go`,
  `transport/stdio.go` and `client.go`) are split by concern, and the
  three cyclomatic-15 functions and `attest.From` come under every
  ceiling. Behaviour is unchanged.

### Security

- **Server text can no longer drive the operator's terminal.** Tool
  names, descriptions, error text and content are cleaned of ANSI escape
  sequences and C0/C1 control characters before the text and Markdown
  reports, the TUI, human-format diagnostics and the text output of
  `call`, `read`, `prompt` and `watch` write them. JSON and NDJSON output
  still carry the server's text exactly.
- **Authorization server metadata must name its own issuer.** A document
  whose `issuer` is not exactly the issuer it was fetched for is refused
  (RFC 8414 §3.3): `discovery.as` fails as critical, the run stops before
  a credential is sent, and the library returns
  `auth.IssuerMismatchError`.
- **The library no longer waits for ever on a silent server.** A
  `passmcp.Client` built without an `HTTPClient`, or with one that sets
  no `Timeout`, abandons a request that has no context deadline after
  `Config.Timeout` (default 60 s, negative for none) without progress;
  an event stream that keeps delivering is not cut.
  `transport.New(endpoint, nil)` does the same (`transport.IdleTimeout`),
  and `auth` uses a client with a 30 s timeout in place of a nil one.
  The CLI already set timeouts and is unchanged.
- **The token store is checked on Windows too.** Windows has no mode
  bits, so the Unix `0600` check never applied there. The store is now
  written with a protected access-control list granting only the current
  user, and one that lets another account (other than SYSTEM and the
  local Administrators) read or change it, has no list, or whose list
  cannot be read is refused, with the `icacls` command that fixes it.
  This makes `golang.org/x/sys` a direct requirement; it was already in
  the Windows binary.
- **`passmcp login`'s loopback listener is bounded.** It answers only
  the redirect URI's path (`/callback`), so a favicon request or a local
  process reaching the port first no longer ends the login, takes only
  the first callback, and gives up after five minutes without a
  redirect instead of listening until interrupted.
- **A discovered endpoint that does not resolve is refused.**
  `auth.URLPolicy.Validate` used to pass a URL whose host name failed to
  resolve and leave it to the dial-time check; it now refuses it, and an
  empty answer too. Behind a proxy from the environment, where the proxy
  resolves names, a failed local lookup is still not a refusal.

### Fixed

- **`--concurrency 0` switches the parallel burst off, as documented.**
  The run specification read a zero as "unset" and replaced it with the
  default of four workers, so the burst ran anyway. The CLI now passes
  an explicit "no burst" (`engine.NoBurst`); a zero sent by a web client
  still means the default.
- **`net.tls.cert` fails a certificate that expired less than a day
  ago.** The days left were rounded toward zero, so one that expired
  within the last 24 hours was reported as a minor warning ("expires in
  0 days") rather than a critical failure. Found by the check's first
  direct test.
- **The coverage badge is checked after it is published.** The edge
  cache in front of the badge's host kept serving a 404, so the badge
  showed no figure. The Coverage Badge workflow now purges that URL when
  a purge token is configured, and reads the badge back.
- `SBOM.md` lists `github.com/charmbracelet/x/term` and the current
  `go.yaml.in/yaml/v3` version.
- The README's FAQ no longer says passmcp cannot test stdio servers, and
  its deprecation window is one release, matching the patch-only
  versioning.
- `MAINTAINERS.md` and `GOVERNANCE.md` describe the repository as owned
  by a personal GitHub account, which it is, not an organisation.

## [0.0.4] — 2026-09-30

### Added

- **Seven new checks, 138 in all.**
  - `protocol.notification_ack`: the reply to `notifications/initialized`
    is 202 with an empty body, judged from the handshake's own exchange.
  - `protocol.content_type`: a POST reply is `application/json` or
    `text/event-stream`.
  - `protocol.missing_session`: a request without the issued
    `Mcp-Session-Id` is refused.
  - `catalog.tools.schema_valid`: each tool's input and output schema is
    structurally valid JSON Schema, with local `$ref`s resolved and
    self-reference bounded. Hand-rolled, no new dependency, and fuzzed.
  - `catalog.tools.order`: `tools/list` answers in a stable order, which
    prompt caching depends on.
  - `execution.resources.uri`: a resource read returns the URI asked for.
  - `execution.prompts.validation`: `prompts/get` without a required
    argument is refused with -32602.
- **Servers on MCP revision 2024-11-05 are graded, not refused.**
  `handshake.protocol_version` warns and names what the revision lacks;
  checks for features it predates are skipped with the revision named. A
  server on the old HTTP+SSE transport is named as such instead of
  failing with an opaque HTTP 405.
- **`passmcp read` and `passmcp prompt`**, read-only counterparts to
  `call` for `resources/read` and `prompts/get`.
- **Availability and latency in `passmcp watch`**: each pulse records its
  latency, a status and an error kind, and the run ends with a success
  rate, p50/p95/p99 and the worst failure streak.
- **`passmcp explain --curl <check-id>`** prints a curl command that
  reproduces the requests a finding cites, with every credential replaced
  by a placeholder such as `${PASSMCP_TOKEN}`.
- **A README demo**, rendered from `.github/demo.tape` by `make demo`.

### Changed

- **passmcp requires passmcp-reporting v0.0.4**, the family's release;
  its API, schemas and predicate are unchanged.
- **A reply that is not JSON names its content type** ("got text/html;
  likely a login, SSO or firewall page, or the wrong path") instead of a
  JSON decode error.
- **`watch --output json` prints one JSON document** (events and a
  summary); it used to print the text form.
- **Release pages are composed by the release workflow** in the family
  layout (Highlights, What's Changed, Checksums, Full Changelog).
- A server that negotiates 2025-03-26 no longer has `outputSchema` checked,
  since that field arrived in 2025-06-18.

### Fixed

- **`watch --once` exits 1** when the server cannot be reached, as the
  documentation says; it exited 0.
- `protocol.missing_session` evidences no SOC 2 or ISO/IEC 27001 control
  and is mapped to none.
- The web shell no longer claims five checks need a stdio server; it names
  what those checks watch.

## [0.0.3] — 2026-09-30

### Changed

- **passmcp requires passmcp-reporting v0.0.3**, the family's release;
  its API, schemas and predicate are unchanged.

### Fixed

- **Stateless tool calls mirror `x-mcp-header` arguments.** Under
  2026-07-28, an argument whose schema carries `x-mcp-header` must also be
  sent as an `Mcp-Param-{Name}` header. passmcp sent none, so a strict
  server answered `tools/call` with -32020 and the execution phase
  reported the server as failing for passmcp's own omission. Strings,
  booleans and integers under a plain `properties` chain are now mirrored,
  encoded like `Mcp-Name`; invalid header names and other types are left
  out.
- **Paging a list stops on a cursor cycle.** `tools/list`,
  `resources/list`, `resources/templates/list` and `prompts/list` stopped
  only when a server repeated the cursor it was just given, so cursors
  that looped over two or more pages kept passmcp paging until the call
  timed out. A revisited cursor, or a list longer than 1,000 pages, now
  fails with `ErrPaginationCycle`, naming the method.
- **`passmcp login` checks the RFC 9207 issuer on the redirect.** It read
  only `code` and `state`, so a redirect naming another authorization
  server, the mix-up attack, was accepted and its token stored, and a
  server that advertises `authorization_response_iss_parameter_supported`
  could never complete a login. It now passes `iss` to the check the
  library already makes.
- **The family manifest lists passmcp-lsp and passmcp-census as
  released.** Both shipped 0.0.2 with the rest of the family, but the
  manifest tagged with passmcp 0.0.2 still called them unreleased, so
  every page generated from it, satellion.com's family table included,
  said so too.

## [0.0.2] — 2026-09-29

The family's second release, and the first in which every repository in
the family moves together: passmcp-lsp and passmcp-census, never tagged
at 0.0.1, first ship at 0.0.2.

### Added

- **Servers that fail on purpose.** `go run ./examples/servers -flaw NAME`
  serves a local MCP server with one deliberate defect, and `-list` names
  each defect and the check that catches it. A test runs passmcp's engine
  against every one on each CI run, so the table cannot drift from what
  passmcp reports.

### Changed

- **The family manifest lists every repository, in one version.**
  `passmcp-graph` and `passmcp-registry` join it as released repositories,
  `passmcp-lsp` and `passmcp-census` as not yet released, and every row is
  in lockstep. Statuses name facts (`released`, `unreleased`, `rejected`)
  rather than intentions, and `ecosystem.json` moves to schema version 2 with
  a `repository` field, because the website's repository is
  `satellion.github.io`.
- **passmcp requires passmcp-reporting v0.0.2**, the family's release of
  the attestation format; its API and predicate are unchanged from v0.0.1.
- **Two more proposals are recorded as considered and rejected**:
  `passmcp-proxy` (an in-path inspector or sanitising shield, ADR 0007) and
  `passmcp-fuzz` (a stress and fuzzing tool, ADR 0008), each with its reason
  in the family table so neither is re-argued from scratch.
- **The README carries the family's standard badge row and component
  table**, and `scripts/readme-check.sh` enforces the badge row.
- **Coverage is published.** A Pages workflow writes the coverage badge's
  endpoint document from the figure CI measures.
- **`scripts/verify-release-versions.sh` runs on every push**, reading the
  version from `CHANGELOG.md` when no tag is given.

### Fixed

- **`protocol.id_echo` names the id the server sent back.** A server that
  answered with the wrong id was reported as `got 0x…`, a memory address,
  rather than the id it returned; a reply with no id now says so.

## [0.0.1] — 2026-09-29

The first release.

### Added

- **A diagnostic for any MCP server.** `passmcp check` connects the way an
  agent would and runs 131 checks in nine phases, from the network and
  discovery through authentication, the handshake, the protocol, the
  catalogue, execution, performance and resilience. Every finding cites the
  request that showed it, and a check that cannot show its property skips
  and says why.
- **Read-only by default.** Only tools annotated `readOnlyHint: true` are
  invoked; anything else needs `--allow-mutations`.
- **Reports and attestations.** Text, Markdown, HTML, JSON, NDJSON, SARIF,
  JUnit and OCSF reports, and an in-toto attestation that a gateway, a
  registry or an auditor can verify offline with passmcp-reporting.
- **Compliance evidence for SOC 2, ISO/IEC 27001 and GDPR.** Every check is
  mapped to the Trust Services Criteria, the 2022 Annex A controls and GDPR
  articles it evidences, or marked `none` with a reason, in Apache-2.0 data
  under `spec/controls/`. `passmcp verify --framework` judges each control
  from an attestation offline, and `passmcp evidence` writes dated CSV and
  JSON bundles. Mappings, not certifications: an auditor certifies.
- **Checks for the attack classes research shows are exploited:**
  cross-server shadowing (`--client-config`), toxic capability
  combinations, instructions injected through tool output, tokens minted
  for another audience (`--wrong-audience-token-env`; passmcp never forges
  one), stdio servers listening on every interface, and unsafe launch
  configuration.
- **`passmcp fleet run`** checks every server in a fleet file, writes an
  attestation per server and reports what changed since the last run by
  kind and severity. A `readOnlyHint` that flips, or a description that
  gains instructions, is critical whatever the score, and an unreachable
  server is reported as such, never as passing. A Kubernetes CronJob
  example ships in `examples/kubernetes/`, and `make e2e-kind` runs it in a
  real cluster and judges it from outside the process.
- **`passmcp discover`** probes only the targets and sources the operator
  names, and records each endpoint that completes an MCP handshake in a
  passmcp-graph store with `--graph`.
- **`passmcp a2a check`** validates an A2A Agent Card, verifies its JWS
  signature over the JCS form, and checks its authentication and
  transport.
- **OCSF export:** `--output ocsf` writes failing and warning findings, and
  fleet changes, as OCSF 1.3.0 events; `--ocsf-endpoint` posts them to the
  operator's collector.
- **`--user-agent`** sets the User-Agent on every HTTP request of a run, and
  **`--retain <duration>`** deletes old reports from `--report-dir`.
- **An acceptance-criteria gate:** every user story's criteria are traced to
  the tests that cite them (`// AC: <ID>`), and a closed story with an
  untested criterion fails the build.

### Security

- **Secrets and personal data are masked** in every report, NDJSON
  telemetry and HAR file, including a token a server echoes back in a tool
  description.
- **Discovered endpoints stay outside the operator's network.** A URL
  learned from a server is checked when it is found and again when it is
  connected to, against the same resolved addresses, so DNS rebinding cannot
  point passmcp inside the network it runs in.
- **EU Cyber Resilience Act evidence:** `SECURITY.md` states the report
  channel and the Article 14 timeline, releases carry a CycloneDX SBOM per
  artefact and SLSA provenance, dependency CVEs that do not affect passmcp
  get an OpenVEX statement, and `docs/compliance/cra.md` links every claim
  to its evidence.
- **No telemetry.** passmcp sends nothing anywhere the operator did not
  name (ADR 0006).
