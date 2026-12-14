# Offline-activation vectors (module 21)

Copied byte for byte with `cp` from the Tamga API repository; never edit by hand.

| Field | Value |
|---|---|
| Source repository | `tamga-api-internal` |
| Branch | `main` (PR-A1, tamga-api-internal#97) |
| Commit | `75d878416fa127e7bcaafadb7d57d39adb5365db` (the merged PR-A1 commit; `offline-request-v1.json` and `offline-bundle-v1.json` verified byte-identical to it) |

| File here | Source in the API repository | SHA-256 |
|---|---|---|
| `offline-request-v1.json` | `tests/fixtures/offline-request-v1.json` | 1cb9793433e4b3b94ab0297e28e149255a47914adb8817965d8926829d42ec14 |
| `offline-bundle-v1.json` | `tests/fixtures/offline-bundle-v1.json` | 081d93ee528b37dbcfef91edf20422d23e9e36b64b640211acc18a6fa2643f6e |
| `server-minted/activate_valid.req` | generated, see below | c98d9ecc929458ff32175caf5d992d681c56415efd52591eb59f4d63a7a68d94 |
| `server-minted/activate_valid.tamga` | generated, see below | ac6cb432c92e5212fe9d8636a5e91f5c801a02551443eabb85570c9f4b8cf04e |
| `server-minted/manifest.json` | generated, see below | bc4eac21b99515e70421fe0a551568de79f88fbe14f651037f3389907b172ca5 |
| `server-minted/renew_older_than_activation.req` | generated, see below | 0fc08e71169944136ddf7e26631aba2b8d76bccbec46f1b651f40e1ea6f6add0 |
| `server-minted/renew_older_than_activation.tamga` | generated, see below | ca7acc4e867ece8a3f9033d53acb372dadc18d3f84ac4919cd1f5fa33a85a174 |
| `server-minted/renew_valid.req` | generated, see below | 42141e4ac07ab594d2cdf4ec8c1feefd2c7c0cf41768908d69afcbef1601cbf4 |
| `server-minted/renew_valid.tamga` | generated, see below | a1b9a5bd33080021a889acac6cadf447674b64b14278aba36ebb7039eedd32cd |

`offline-request-v1.json` and `offline-bundle-v1.json` come from
`tests/fixtures/generate_ml_dsa_vectors.py` (Python `cryptography`, independent
of the aws-lc the server and this crate use).

`server-minted/` is the output of `cargo run --example gen_offline_bundle_fixtures -- <dir>`
in the API repository (run at `c2fa947`; the generator's behaviour is unchanged at the commit above): bundles made by the server's own encoders, with real
encrypted `.lic` and `.mach` files, a known licence key and fingerprint, and a
manifest naming the request each answers and the outcome an SDK must see. ML-DSA
signing is randomised, so regenerating changes every signature and `jti`: these
are **verify-only** vectors. Assert that they verify, never that a signature
this crate produces equals a committed one.

Used by `src/offline/tests/vectors.rs` and `src/offline/tests/server_minted.rs`;
`tests/offline_fixtures_provenance.rs` fails when a file no longer matches the
hash above.

The API repository commits only the generator; `server-minted/` here is the
copy this crate generated and tests, and other SDKs vendor it byte for byte
(same SHA-256 as the table above) instead of regenerating it.
