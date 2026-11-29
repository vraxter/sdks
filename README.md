# Vraxter SDKs (`github.com/vraxter/sdks`)

Official **Apache-2.0** SDK monorepo and skill packaging toolchain for building, testing, compiling, and cryptographically signing WebAssembly (`wasip1/wasm`) skills targeting **Vraxter Core `v1.0.0`**.

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| [`go/`](go/) | Zero-dependency Go SDK (`github.com/vraxter/sdks/go`, 100 % Go stdlib) implementing the frozen `vraxter_host` WASM/WASI ABI, typed `Run[In, Out]`, `HTTP`/`TCPProbe`/`TLSProbe` clients, `QuotaFS`/artifact helpers, bounded redacted `stderr` logging, and native `go/mock` harness. |
| [`cmd/vxpkg/`](cmd/vxpkg/) | Static zero-CGO CLI for Ed25519 keygen, skill scaffolding (`init`), RFC 8785 (JCS) + Ed25519 signing & `.vxpkg` packaging (`pack`), offline verification (`verify`), inspection (`inspect`), and extraction (`unpack`) for `vraxterd --skills-dir`. |
| [`examples/tls-cert-audit/`](examples/tls-cert-audit/) | Production-grade read-only compliance skill auditing TLS versions, certificate expiry, issuer chains, and SANs, emitting verifiable JSON/Markdown report artifacts. |
| [`conformance/`](conformance/) | Golden ABI wire payloads, signed `SkillManifest` JCS vectors, and negative validation fixtures shared across SDK implementations. |

---

## Quickstart: Author, Test, Compile, Pack & Verify a Skill

Requires **Go 1.26+** (`CGO_ENABLED=0`).

### 1. Build the `vxpkg` Packager

```bash
cd cmd/vxpkg
CGO_ENABLED=0 go build -trimpath -o ../../bin/vxpkg .
cd ../..
```

### 2. Generate Author Ed25519 Keys

```bash
./bin/vxpkg keygen --out-priv ./author.key --out-pub ./author.pub
```

Add the 64-character hex public key from `author.pub` to `security.trusted_skill_pub_keys` in your `vraxter-core` `config.yaml`.

### 3. Test Natively Without Running `vraxterd`

Skills written with `github.com/vraxter/sdks/go` run natively via `go test` using `github.com/vraxter/sdks/go/mock`:

```bash
cd examples/tls-cert-audit
CGO_ENABLED=0 go test -cover -v ./...
```

### 4. Compile to `wasip1/wasm`

```bash
GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tls-cert-audit.wasm .
cd ../..
```

### 5. Sign, Pack, Verify & Inspect `.vxpkg`

```bash
# Validate manifest + static WASM imports/tables/memory, compute SHA-256, sign with Ed25519 (RFC 8785 JCS)
./bin/vxpkg pack \
  --wasm ./examples/tls-cert-audit/tls-cert-audit.wasm \
  --manifest ./examples/tls-cert-audit/skill.yaml \
  --key ./author.key \
  -o ./tls-cert-audit.vxpkg

# Verify SHA-256 digest, Ed25519 signature, and WASM import/limit compliance offline
./bin/vxpkg verify --bundle ./tls-cert-audit.vxpkg --pubkey ./author.pub

# Inspect metadata, permissions, resource caps, and signing fingerprint
./bin/vxpkg inspect --bundle ./tls-cert-audit.vxpkg
```

To deploy directly into `vraxterd --skills-dir ./skills`, extract the paired `<name>.manifest.json` and `<name>.wasm`:

```bash
./bin/vxpkg unpack --bundle ./tls-cert-audit.vxpkg --out-dir ./skills
```

---

## Frozen `vraxter-core v1.0.0` Compatibility Guarantees

- **Host Module**: Exact `//go:wasmimport vraxter_host` bindings (`http_request`, `tcp_probe`, `tls_probe`) with automatic response-buffer growth on `-4` (`hostErrBufferTooSmall`) and typed errors for `-1..-5`.
- **Static WASI Sandbox Compliance**: Enforces the exact 29 allowed `wasi_snapshot_preview1` imports, `<= 16` tables, `<= 10,000` table elements, `max_memory_pages <= 65536`, and all 8 positive `ResourceLimits` fields.
- **Cryptographic Parity**: `vxpkg` produces byte-for-byte identical RFC 8785 (JCS) canonical JSON and lowercase hex Ed25519 signatures verified by `vraxter-core/internal/sandbox.VerifyBundle`.

---

## License & Security

- Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).
- Report security issues privately per [SECURITY.md](SECURITY.md) (`security@vraxter.io`).
- See [CONTRIBUTING.md](CONTRIBUTING.md) for engineering standards.
