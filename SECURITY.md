# Security Policy

## Supported Versions

Vraxter LLC maintains security fixes for the official `github.com/vraxter/sdks` monorepo aligned with `vraxter-core` ABI lines:

| Release Line | Target `vraxter-core` ABI | Security Support |
| :--- | :--- | :--- |
| `1.0.x` | `vraxter-core v1.0.x` (`vraxter_host` v1) | Supported |
| `< 1.0` | Pre-release | Unsupported |

## Reporting a Vulnerability

**Do not disclose security vulnerabilities in public GitHub issues, pull requests, or discussion forums.**

Report suspected vulnerabilities privately to **security@vraxter.io** with:

1. Affected module (`go/`, `cmd/vxpkg/`, or an example skill) and exact commit/tag.
2. Impact class (e.g., Ed25519 signature verification bypass, RFC 8785 JCS canonicalization discrepancy, WASM static import check bypass, `.vxpkg` archive path traversal/decompression bomb, or secret leakage in guest logs).
3. Minimal reproduction steps, proof-of-concept manifest/bundle, or failing unit test.

## Response Targets

| Milestone | Target Window |
| :--- | :--- |
| Initial Acknowledgment | Within 24 business hours |
| Triage & Severity Classification | Within 72 hours |
| Critical / High Fix Release | Within 7–14 calendar days |
| Coordinated Public Disclosure | Up to 90 days (or earlier upon patch release) |

## Scope & Safe Harbor

Security findings in `github.com/vraxter/sdks` — including ABI mismatch bugs that could weaken `vraxter-core` containment guarantees — are in scope. Good-faith vulnerability research performed strictly against local builds and test suites is welcomed under coordinated disclosure.
