# Contributing to Vraxter SDKs

Thank you for contributing to `github.com/vraxter/sdks`. All contributions to this repository are licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).

## Mandatory Engineering Guardrails

Every pull request must satisfy the automated gates enforced by [.github/workflows/ci.yml](.github/workflows/ci.yml):

1. **Zero-CGO (`CGO_ENABLED=0`)**: All builds, cross-compiles, and tests across `go/`, `cmd/vxpkg/`, and `examples/` must succeed with `CGO_ENABLED=0`.
2. **Zero External Dependencies in `go/`**: `github.com/vraxter/sdks/go` must depend **strictly on the Go standard library** (zero `require` entries in `go/go.mod`) so compiled `wasip1/wasm` skill binaries stay minimal, deterministic, and auditable.
3. **File Length Ceiling (`<= 350` lines)**: Every production `.go` file (excluding `*_test.go`) must be **at most 350 lines**. Split cohesive helpers into dedicated files rather than growing monoliths.
4. **Test Coverage (`>= 85 %`)**: Every Go package must maintain at least **85 % statement coverage**, including negative and adversarial security test cases (path traversal, quota overflow, signature tampering, invalid manifests, forbidden WASM imports).
5. **100 % Binary & Cryptographic Compatibility with `vraxter-core v1.0.0`**:
   - WASM host imports must target the exact `vraxter_host` module (`http_request`, `tcp_probe`, `tls_probe`) and exact linear-memory JSON ABI defined in `vraxter-core/docs/03-wasm-abi.md`.
   - `SkillManifest` Ed25519 signatures must use exact RFC 8785 (JCS) canonicalization preserving 64-bit integer precision.
   - `conformance/` golden vectors must remain green.

## Local Verification Commands

```bash
# 1. Go SDK (zero external dependencies)
(cd go && CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test -cover -count=1 ./...)

# 2. vxpkg CLI packager & signer
(cd cmd/vxpkg && CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test -cover -count=1 ./...)

# 3. Reference skill tests & real wasip1/wasm build
(cd examples/tls-cert-audit && CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test -cover -count=1 ./...)
(cd examples/tls-cert-audit && CGO_ENABLED=0 GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags="-s -w" -o tls-cert-audit.wasm .)
```

On Linux/macOS with a C toolchain (as in CI), also run `go test -race -cover ./...`.

## Licensing & Sign-Off

By submitting a pull request, you certify that you have the legal right to contribute the work under the Apache-2.0 License ([LICENSE](LICENSE)) and agree to follow [SECURITY.md](SECURITY.md) for any security-sensitive issues.
