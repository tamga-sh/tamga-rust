# Test Fixtures

- [`ml-dsa/`](ml-dsa/PROVENANCE.md) — the Tamga API's own ML-DSA-87
  conformance vectors: a licence file (plain and encrypted), a machine file,
  certificates signed under the wrong context string, offline `v3.` proofs and
  signed validation replies. They are produced by an implementation
  independent of this crate's, so a pass means this SDK's verifier agrees with
  the server rather than with itself. Verify-only: ML-DSA signing is
  randomised.
- [`machine-file-ml-dsa/`](machine-file-ml-dsa/README.md) — machine files
  written by the server's real `encode_machine_file`, with a manifest.
- [`fingerprint/`](fingerprint) and [`hardware-fingerprint/`](hardware-fingerprint)
  — machine-fingerprint vectors, unrelated to signing.

Anything that must prove interop with the server belongs here as a copy of a
server-generated file. The helpers in `tests/common/mod.rs` build their own
signed files only to reach verifier branches a captured file cannot, and so
only prove the verifier agrees with itself.

The older Ed25519 / ECDSA / RSA fixtures were removed with those algorithms:
files signed before the ML-DSA-87 release no longer verify.
