# Wycheproof test vectors

The JSON files in this directory are **not checked in**. They are downloaded,
unmodified, from the [C2SP/wycheproof](https://github.com/C2SP/wycheproof)
project (`testvectors_v1/`) by `scripts/fetch-wycheproof.mjs`, which
`npm run node:test` runs automatically. To fetch them by hand:

```bash
npm run wycheproof:fetch                          # latest upstream main
WYCHEPROOF_REF=<sha-or-tag> npm run wycheproof:fetch   # a specific upstream ref
```

- **Always latest:** every run, local or CI, resolves upstream `main` to its
  current commit SHA (logged as `Fetching ... from C2SP/wycheproof@<sha>`) and
  tests against it. Files are only re-downloaded when that SHA changes. To
  reproduce an old CI run, set `WYCHEPROOF_REF` to the SHA from its log.
- **New failures:** a Wycheproof spec that fails without any SDK change means
  upstream added a case the SDK (or a spec) doesn't handle yet.
- **Adding a file:** add its name to `FILES` in the fetch script and a row to
  the table below.
- **Pinned files:** files upstream has removed from `main` are listed in
  `PINNED_FILES` with the last commit that has them, and are always fetched
  from that commit.

Wycheproof is licensed under the Apache License 2.0; see
<https://github.com/C2SP/wycheproof/blob/main/LICENSE>.

| File | Exercised by |
| --- | --- |
| `aes_gcm_test.json` | `tests/wycheproof-aes-gcm.spec.ts` |
| `ed25519_test.json` | `tests/wycheproof-ed25519.spec.ts` |
| `eddsa_test.json` (pinned, legacy `testvectors/`: private keys for `ed25519_test.json`'s public keys) | `tests/wycheproof-ed25519.spec.ts` |
| `x25519_test.json` | `tests/wycheproof-x25519.spec.ts` |
| `hmac_sha256_test.json` | `tests/wycheproof-hmac.spec.ts` |
| `hmac_sha384_test.json` | `tests/wycheproof-hmac.spec.ts` |
| `hmac_sha512_test.json` | `tests/wycheproof-hmac.spec.ts` |
| `hmac_sha3_256_test.json` | `tests/wycheproof-hmac.spec.ts` |
| `hmac_sha3_384_test.json` | `tests/wycheproof-hmac.spec.ts` |
| `hmac_sha3_512_test.json` | `tests/wycheproof-hmac.spec.ts` |
| `aes_cmac_test.json` (AES-192 groups skipped: no AES-192 CMAC) | `tests/wycheproof-aes-cmac.spec.ts` |
| `chacha20_poly1305_test.json` | `tests/wycheproof-chacha20-poly1305.spec.ts` |
| `aes_gcm_siv_test.json` | `tests/wycheproof-aes-gcm-siv.spec.ts` |
| `mlkem_1024_semi_expanded_decaps_test.json` | `tests/wycheproof-ml-kem.spec.ts` |
| `mldsa_65_sign_seed_test.json` | `tests/wycheproof-ml-dsa.spec.ts` |
| `mldsa_65_verify_test.json` | `tests/wycheproof-ml-dsa.spec.ts` |
| `rsa_pss_2048_sha256_mgf1_32_test.json` | `tests/wycheproof-rsa.spec.ts` |
| `rsa_signature_2048_sha256_test.json` | `tests/wycheproof-rsa.spec.ts` |

Not covered, and why:

- **Ascon** — `cas-lib` implements NIST SP 800-232 Ascon-AEAD128 (`ascon-aead`
  0.5.x); Wycheproof currently only ships vectors for the pre-standard
  Ascon v1.2 family (`ascon128`, `ascon128a`, `ascon80pq`).
- **RSA signatures other than 2048-bit RS256 / PS256 with a 32-byte salt** —
  `RSAWrapper` only signs SHA-256 PKCS#1 v1.5 (`RS256`) and SHA-256 PSS with
  MGF1-SHA-256 and a 32-byte salt (`PS256`), so the other hash, salt-length
  and `_params` files don't apply. The larger-key RS256 files would, but
  aren't wired up yet. Interop with Node's `crypto.sign` / `crypto.verify` is
  tested in `tests/asymmetric.spec.ts`.
- **AES-GCM / AES-GCM-SIV / ChaCha20-Poly1305 vectors with AAD, non-96-bit
  IVs, or AES-192 keys** — the SDK's API surface does not accept AAD, only
  takes 96-bit nonces, and does not expose AES-192.
- **ML-KEM seed-form vectors** (`mlkem_1024_test.json`, encaps/keygen files) —
  the SDK's decapsulation takes the expanded 3168-byte key, so only the
  semi-expanded decaps file applies; encapsulation is randomized and cannot be
  vector-tested.
- **PBKDF2** — the SDK's PBKDF2 uses HMAC-SHA3-256; Wycheproof only ships
  vectors for HMAC-SHA1/224/256/384/512.
- **ML-DSA vectors with a context string, hedged `rnd`, or precomputed μ**
  (and `mldsa_65_sign_noseed_test.json`, ML-DSA-44/87) — the SDK exposes only
  ML-DSA-65, signs deterministically with an empty context, and takes the
  32-byte seed as the signing key, so those cases are skipped (the skip counts
  are pinned in the spec).
- **SLH-DSA** — no Wycheproof vectors exist for it yet.
- **SHA-2 / SHA-3 / BLAKE2 hashing** — Wycheproof ships no plain digest
  vectors. SHA2-256/512 are covered by the NIST CAVS `.rsp` vectors in
  `tests/data/hashers/` (`tests/hasher.spec.ts`), and exercised through
  Wycheproof indirectly via `hmac_sha256_test.json` / `hmac_sha512_test.json`.
- **HPKE, password hashers, zstd** — no applicable Wycheproof vector sets.
