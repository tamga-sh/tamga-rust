# ML-DSA-87 conformance vectors

Copied unchanged from the Tamga API repository, where they are generated and
asserted against by the server's own test suite:

| File here | Source in `tamga-api` |
|---|---|
| `ml_dsa_vectors.json` | `tests/fixtures/ml_dsa_vectors.json` |
| `offline-proof-v3.json` | `tests/fixtures/offline-proof-v3.json` |
| `response-signature.json` (version 4) | `tests/fixtures/response-signature.json` |

Generator: `tests/fixtures/generate_ml_dsa_vectors.py` in that repository
(Python `cryptography` 48 or later, an implementation independent of the
aws-lc the server and this crate use). Source: branch
`feat/p384-signing-migration`, commit `3551a92`, the release that made
ML-DSA-87 (FIPS 204, with a context string per format) the only signature.

`ml_dsa_vectors.json`'s `wrong_context` set holds three certificates, two
offline proofs (`offline_proofs`) and signed replies in the shape of
`response-signature.json` cases (`validation_responses`), each signed by the
vector key over the right bytes but under the wrong context (or none). Every
one must be refused at the signature step.

ML-DSA signing is randomised, so these are **verify-only** vectors: assert that
they verify, never that a signature this crate produces equals a committed one.
Do not edit them by hand; copy a regenerated set from the API repository.

The private key in `ml_dsa_vectors.json` belongs to a throwaway vector account
and signs nothing real; the tests use it only to re-sign deliberately modified
messages.

Used by `tests/ml_dsa_vectors.rs`, `tests/proof_v3.rs`,
`tests/response_signing.rs` and the unit tests in `src/crypto/ml_dsa.rs` and
`src/checkout/key_set.rs`.
