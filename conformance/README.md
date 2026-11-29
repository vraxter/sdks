# Vraxter ABI & Bundle Conformance Vectors (`v1.0.0`)

This directory contains language-neutral golden test vectors guaranteeing 100 % binary, JSON-wire, and cryptographic compatibility between SDK implementations (`github.com/vraxter/sdks`) and **`vraxter-core v1.0.0`**.

## Contents

| File | Purpose |
| :--- | :--- |
| `abi_vectors.json` | Normative `vraxter_host` module name, exact 3 hostcalls (`http_request`, `tcp_probe`, `tls_probe`), exact 29 allowed `wasi_snapshot_preview1` imports, error codes `-1..-5`, JSON wire contracts, and `ArtifactWriter` filename rules. |
| `valid_manifest.json` | Cryptographically signed RFC 8785 (JCS) `SkillManifest` paired with `test_author.pub` and deterministic minimal WASM fixture hex (`minimal_wasm_hex`), verified against `vraxter-core/internal/sandbox.VerifyBundle`. |
| `invalid_manifests.json` | Negative manifest cases that every packager/validator must reject fail-closed (invalid `trust_tier`, `max_memory_pages > 65536`, non-positive limits, `max_file_bytes > max_disk_bytes`, external `$ref`, empty `secret_ref`, wildcard domain, `/0` CIDR). |
| `test_author.pub` | Deterministic non-production Ed25519 test public key (64-char hex) corresponding to `valid_manifest.json` (never use in production). |
