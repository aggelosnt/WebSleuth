# WebSleuth

[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![Edition](https://img.shields.io/badge/edition-2024-blue.svg)](https://doc.rust-lang.org/edition-guide/rust-2024/index.html)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Status](https://img.shields.io/badge/status-v0.1%20alpha-yellow.svg)](#roadmap)

> An educational web application security assessment tool written in Rust.

WebSleuth inspects HTTP responses for common security misconfigurations —
security headers and cookie attributes — and produces a structured report as
colored terminal output or JSON. It is built as a learning project for web
security, HTTP networking, and production-style Rust engineering.

**Status: v0.1 alpha.** Header and cookie analysis work end-to-end against
local and authorized remote targets. TLS analysis, HTTP method analysis,
information disclosure checks, and the local vulnerability research modules
are on the [roadmap](#roadmap).

---

## Safety and responsible use

WebSleuth is a **passive assessment tool**. It sends one ordinary HTTP `GET`
request per scan and analyzes the response — no payloads, no fuzzing, no
brute force, no destructive methods, no stealth.

- **Localhost by default.** Non-loopback targets are refused unless
  `--allow-external` is passed. This is enforced in the configuration layer
  before any request is made.
- **Only scan systems you own or have explicit written authorization to
  test.** Unauthorized scanning can be unlawful even when the requests are
  harmless.
- **Redirects are restricted.** Redirects are only followed to the same host,
  with a maximum of 5 hops, and can be disabled entirely with
  `--no-redirects`. A scan never expands to unrelated hosts.
- **TLS certificate validation is always on.** WebSleuth never disables
  certificate verification.
- **Cookie values and secrets are never printed.** Findings contain only
  cookie names and attribute summaries.

Findings are heuristic. WebSleuth is not a substitute for manual security
review, a professional penetration test, or code audit.

---

## What it does today (v0.1)

- **Security header analysis** — `Content-Security-Policy`,
  `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy`.
- **Cookie analysis** — `HttpOnly`, `Secure`, `SameSite`, `Domain`, `Path`,
  and expiration, using a real cookie parser (`cookie` crate), handling
  multiple `Set-Cookie` headers per response.
- **Scheme-aware findings** — HSTS and cookie `Secure` are only reported as
  issues where they actually apply (HTTPS vs HTTP).
- **Two output formats** — colored, severity-sorted terminal report and
  machine-readable JSON (`--output json`; stdout is pure JSON in this mode).
- **Safety policy** — localhost-only default, explicit `--allow-external`
  opt-in, same-host redirect restriction, request timeouts.
- **Local test suite** — unit tests per check plus integration tests against
  ephemeral `TcpListener` fixtures; no public network involved.

---

## Installation

Requires **Rust 1.85 or newer** (edition 2024).

```bash
# check your toolchain
rustc --version

git clone <your-repo-url>
cd websleuth

# debug build + run
cargo run -- scan http://localhost:8080

# or build a release binary
cargo build --release
./target/release/websleuth scan http://localhost:8080
```

WebSleuth uses `rustls` (pure Rust TLS) rather than OpenSSL, so there are no
system TLS dependencies on macOS, Linux, or Windows.

---

## Usage

```bash
websleuth scan <TARGET> [OPTIONS]
```

| Option | Default | Description |
|---|---|---|
| `<TARGET>` | — | Target URL. Must be loopback unless `--allow-external` is given. |
| `--output <terminal\|json>` | `terminal` | Report format. JSON mode writes only JSON to stdout. |
| `--timeout <seconds>` | `15` | Per-request timeout. Must be greater than 0. |
| `--allow-external` | off | Permit scanning non-localhost targets. Only use with authorization. |
| `--no-redirects` | off | Do not follow HTTP redirects. |
| `-v, --verbose` | off | Accepted and stored in config; extra diagnostic output is planned (see [Limitations](#known-limitations)). |

### Examples

```bash
# Local development server — no flags needed
websleuth scan http://localhost:8080

# IPv6 loopback (quote the brackets in zsh)
websleuth scan 'http://[::1]:8080'

# JSON for scripting
websleuth scan http://localhost:8080 --output json | jq '.summary'

# A site you own, over HTTPS
websleuth scan https://www.your-site.example --allow-external

# Short timeout, no redirects
websleuth scan http://localhost:3000 --no-redirects --timeout 5
```

### Sample terminal output (illustrative)

```text
WebSleuth v0.1.0
target:             http://127.0.0.1:8080/
timestamp:          2025-01-01T12:00:00Z
http_status:        200
duration_ms:        3
checks_performed:   security-headers, cookies

findings: 14 (1 medium, 5 low, 8 info)

[MEDIUM  ] cookie.same_site_none_without_secure — Cookie `thirdparty` uses SameSite=None without Secure
       SameSite=None marks the cookie as cross-site usable, but modern browsers
       reject SameSite=None cookies unless Secure is also set...
       evidence:    cookie `thirdparty` (value redacted): no-HttpOnly, no-Secure, SameSite=None, Domain=<unset>, Path=/
       remediation: Add Secure to any cookie using SameSite=None, or switch to SameSite=Lax.

[LOW     ] header.missing.xcto — Missing X-Content-Type-Options header
       Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses...
       remediation: Send X-Content-Type-Options: nosniff on all responses.

[INFO    ] header.hsts.not_applicable_http — Strict-Transport-Security not applicable over HTTP
       ...
```

Findings in the terminal view are sorted by severity (most severe first).

### JSON output shape

```json
{
  "target": "https://example.test/",
  "timestamp": "2025-01-01T12:00:00Z",
  "duration_ms": 142,
  "http_status": 200,
  "checks_performed": ["security-headers", "cookies"],
  "findings": [
    {
      "id": "header.missing.csp",
      "title": "Missing Content-Security-Policy header",
      "severity": "medium",
      "category": "headers",
      "description": "...",
      "remediation": "...",
      "references": ["..."]
    }
  ],
  "summary": {
    "total": 6,
    "by_severity": { "info": 2, "low": 3, "medium": 1 }
  }
}
```

Optional fields (`evidence`, `remediation`, `references`) are omitted when
absent. `summary.by_severity` is deterministically ordered.

---

## Findings reference

Finding IDs are stable strings intended for diffing and suppression.

### Security headers (`security-headers`)

| Check | Finding ID | Severity |
|---|---|---|
| CSP missing | `header.missing.csp` | Medium |
| CSP contains `'unsafe-inline'` | `header.csp.unsafe_inline` | Low |
| CSP contains `'unsafe-eval'` | `header.csp.unsafe_eval` | Low |
| HSTS missing over HTTPS | `header.missing.hsts` | Medium |
| HSTS over plain HTTP (not applicable) | `header.hsts.not_applicable_http` | Info |
| HSTS `max-age=0` | `header.hsts.disabled` | Low |
| HSTS `max-age` below 180 days | `header.hsts.low_max_age` | Low |
| `X-Content-Type-Options` missing | `header.missing.xcto` | Low |
| `X-Content-Type-Options` ≠ `nosniff` | `header.misconfigured.xcto` | Low |
| `X-Frame-Options` missing | `header.missing.xfo` | Low |
| `X-Frame-Options` non-standard value | `header.misconfigured.xfo` | Low |
| `Referrer-Policy` missing | `header.missing.referrer_policy` | Low |
| `Referrer-Policy: unsafe-url` | `header.referrer_policy.unsafe_url` | Medium |
| `Permissions-Policy` missing | `header.missing.permissions_policy` | Info |

### Cookies (`cookies`)

| Check | Finding ID | Severity |
|---|---|---|
| `HttpOnly` missing | `cookie.missing.http_only` | Low |
| `Secure` missing over HTTPS | `cookie.missing.secure` | Low |
| `Secure` missing over plain HTTP | `cookie.secure.not_applicable_http` | Info |
| `SameSite` absent | `cookie.missing.same_site` | Low |
| `SameSite=None` without `Secure` | `cookie.same_site_none_without_secure` | Medium |
| `Domain` explicitly set | `cookie.domain.set` | Info |
| `Path=/` | `cookie.path.root` | Info |
| Session cookie (no expiry) | `cookie.session` | Info |
| `Max-Age=0` | `cookie.expiration.immediate` | Info |
| `Max-Age` over one year | `cookie.expiration.long_lived` | Low |
| Unparseable `Set-Cookie` header | `cookie.unparseable` | Info |

Cookie evidence always shows `name` and attribute summary only — never the
cookie value.

---

## Architecture

```text
websleuth/
├── Cargo.toml
├── README.md
├── LICENSE-MIT / LICENSE-APACHE
├── src/
│   ├── main.rs            thin entry point: CLI → config → scan → output
│   ├── lib.rs             library root (so tests/ can import the crate)
│   ├── cli.rs             clap definitions; TryFrom<ScanArgs> for ScanConfig
│   ├── config.rs          validated ScanConfig + localhost safety policy
│   ├── error.rs           typed WebSleuthError (thiserror)
│   ├── scanner.rs         HTTP fetch, redirect policy, scan orchestration
│   ├── models/
│   │   ├── finding.rs     Finding, Severity, Category
│   │   └── report.rs      Report, Summary
│   ├── checks/
│   │   ├── mod.rs         Check trait
│   │   ├── headers.rs     HeadersCheck
│   │   └── cookies.rs     CookiesCheck
│   └── output/
│       ├── mod.rs         dispatch on OutputFormat
│       ├── terminal.rs    colored, severity-sorted renderer
│       └── json.rs        serde_json renderer
└── tests/
    └── scanner_tests.rs   integration tests against local TcpListener fixtures
```

### Design principles

- **The safety gate lives at the configuration boundary.** `ScanConfig` is
  produced by `TryFrom<ScanArgs>`, which validates the target and timeout.
  Every downstream module can assume the config has already been checked.
- **Checks are pure.** Each check implements the `Check` trait and operates
  only on a `FetchedResponse` — no network I/O inside checks. That keeps them
  unit-testable with synthetic responses.
- **Network I/O is isolated** in `scanner::fetch`, which is the only place
  that talks to the network.
- **Findings are data.** Checks return `Finding` structs; rendering is
  separate, so the same report can be emitted as terminal text, JSON, or
  future formats without touching check logic.
- **Redaction is structural.** Checks never include cookie values in
  findings; the test suite asserts this as an invariant.

---

## Testing

```bash
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

- **Unit tests** live next to the code (`#[cfg(test)] mod tests`) and cover
  each check with synthetic `FetchedResponse` fixtures: missing/misconfigured/
  correct headers, HTTPS vs HTTP HSTS logic, CSP unsafe directives, cookie
  attribute combinations, malformed cookies, redaction assertions, config and
  CLI validation.
- **Integration tests** (`tests/scanner_tests.rs`) spawn ephemeral
  `TcpListener` servers on `127.0.0.1` serving canned HTTP bytes and exercise
  the full pipeline: well-configured server, bare server, multiple
  `Set-Cookie` headers, malformed cookie, blocked cross-host redirect,
  followed same-host redirect, and `--no-redirects`.
- **No public network is touched by tests.**

---

## Roadmap

- [x] **v0.1** — CLI, safety gate, HTTP client with redirect policy, security
  header check, cookie check, terminal + JSON output, local test suite.
- [ ] **v0.2** — finding classification refinements, stable JSON schema,
  improved error handling.
- [ ] **v0.3** — TLS certificate analysis, HTTP method analysis, information
  disclosure detection.
- [ ] **v0.4** — local XSS research module (deliberately vulnerable app +
  secure comparison environment).
- [ ] **v0.5** — SQL injection educational module (vulnerable vs
  parameterized query comparison, local database).
- [ ] **v0.6** — async scanning, controlled concurrency, rate limiting.
- [ ] **v1.0** — complete CLI, professional reports, documentation, full test
  suite, GitHub-ready release.

---

## Known limitations (v0.1)

- One `GET` request per scan; no crawling, no authenticated sessions, no
  parameter discovery.
- TLS inspection is not implemented yet — certificate validation is always on
  (never disabled), but certificate details are not reported.
- `--verbose` is accepted and stored in config, but does not yet produce
  extra output.
- The process exits `0` on a successful scan and `1` on errors (invalid URL,
  refused target, fetch failure). Severity-based exit codes for automation
  are planned.
- Checks are heuristic; they cannot see application behavior, login flows,
  or server-side configuration.
- v0.1 has been run on macOS; the dependency set (`rustls`, no OpenSSL) is
  chosen to build on Linux and Windows as well, but those platforms have not
  been verified yet.

---

## Contributing

Issues and pull requests are welcome. Please keep the safety policy intact:
localhost-only default, explicit `--allow-external`, same-host redirect
restriction, no destructive methods, and no secrets in findings. New checks
should implement the `Check` trait, include unit tests with synthetic
responses, and never print cookie values or credentials.

---

## License

Licensed under either of

- Apache License, Version 2.0
- MIT license

at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.

---

## Disclaimer

WebSleuth is provided for educational purposes and for assessing systems you
own or are explicitly authorized to test. You are responsible for complying
with the laws and regulations applicable in your jurisdiction. The authors
accept no liability for misuse or damage caused by this software.
