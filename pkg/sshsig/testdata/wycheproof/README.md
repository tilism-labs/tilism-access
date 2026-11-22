# Wycheproof vectors

These files are test vectors from Project Wycheproof, copied unchanged and used by `wycheproof_test.go`.

- Source: https://github.com/C2SP/wycheproof, directory `testvectors_v1/`
- Commit: `65ca494727a52944c204441c860b039e6786b99b` (2026-11-11, "vectorgen: document Go version requirements")
- Licence: Apache License 2.0. The licence text is the `LICENSE` file of that repository, and it is the same licence
  as this repository's `LICENSE`. Upstream has no NOTICE file, so `NOTICE` here has no entry for it.
- Changes: none. The SHA-256 of each file is below, so a changed copy is visible.

| File | What it checks | SHA-256 |
|---|---|---|
| `ed25519_test.json` | Ed25519 | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |
| `ecdsa_secp256r1_sha256_p1363_test.json` | ECDSA P-256 with SHA-256 | `c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986` |
| `ecdsa_secp384r1_sha384_p1363_test.json` | ECDSA P-384 with SHA-384 | `e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be` |
| `ecdsa_secp521r1_sha512_p1363_test.json` | ECDSA P-521 with SHA-512 | `d294cbe0485dff0a2c53f6b363103ddb81c444e7e5ee44df56549ea92b873840` |
| `rsa_signature_2048_sha256_test.json` | RSA PKCS#1 v1.5, 2048-bit, SHA-256 (`rsa-sha2-256`) | `94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393` |
| `rsa_signature_2048_sha512_test.json` | the same with SHA-512 (`rsa-sha2-512`) | `16ea24b039905d054bdb6004f5fd179374e150b7b6d73a7ba654b6d00eab12ef` |
| `rsa_signature_3072_sha256_test.json` | 3072-bit, SHA-256 | `0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43` |
| `rsa_signature_3072_sha512_test.json` | 3072-bit, SHA-512 | `09aa3336fdb7be216180ce944ca7b2a052e1de38c210435c19506327d4a36ebd` |
| `rsa_signature_4096_sha256_test.json` | 4096-bit, SHA-256 | `957aca128e30bd02c8982f8ca482d6521d16683f4bbc3f193cdfd4c8f04bc667` |
| `rsa_signature_4096_sha512_test.json` | 4096-bit, SHA-512 | `9d6e67b1eb0d7040db411835238efd20e9302399a258bdff82de3f38e0f2855a` |

## Coverage

The ECDSA files are the P1363 ones, with `r` and `s` as two fixed-width integers, because that maps onto the two
mpints of an SSH ECDSA signature. A vector whose signature has another length (for example a truncated one) has no
SSH encoding, so the test counts it and does not run it. The DER-encoded files are not used, since SSH has no DER
signature form. The curves secp256k1, the Brainpool curves and the P-224 curve are not used, because SSH has no key
type for them. The 8192-bit RSA files are not used, only to keep the test fast.

The key type `ssh-ed25519` and the three NIST curves are covered by the files above, and so is RSA with the two SHA-2
signature algorithms the package accepts. `ssh-rsa` with SHA-1 and DSA are refused by the package, so they have no
vectors here, and the FIDO key types wrap ECDSA and Ed25519 with extra fields that Wycheproof does not model.

## Updating

Copy the same file names from a newer commit of `testvectors_v1/`, run the tests, and update the commit and the
checksums above.
