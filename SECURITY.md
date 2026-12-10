# Security Policy

## Scope

`tamga-rust` is the reference implementation for the whole Tamga SDK family — `tamga-c` exposes this exact crate through a C ABI, and `tamga-java`/`tamga-swift` bind to `tamga-c` in turn. A cryptographic bug here propagates to three other SDKs. The highest-risk code lives in:

- [`src/crypto/`](src/crypto/) — ML-DSA-87 (FIPS 204) verification with a per-format context string, through aws-lc via `aws-lc-sys` (`src/crypto/ml_dsa.rs`, the only `unsafe` code outside the hardware readers), AES-256-GCM, and the HKDF-SHA256 derivations for both offline file types.
- [`src/response_signature.rs`](src/response_signature.rs) — signed validation replies (the `meta.signed` body envelope).
- [`src/checkout/`](src/checkout/) — `.lic`/`.mach` file parse/verify/decrypt.
- [`src/proof_v3.rs`](src/proof_v3.rs) — offline `v3.` proof verification.

## Supported Versions

This SDK is pre-1.0; the latest published minor version receives security
fixes. Once a 1.x series exists, the two most recent minor versions will
receive security patches.

## Reporting a Vulnerability

**Do not open a public GitHub issue for a suspected security vulnerability.**

Report it privately via GitHub's [private vulnerability reporting](https://github.com/tamga-sh/tamga-rust/security/advisories/new)
feature on this repository. Include:

- The affected file(s)/function(s) and, if possible, a minimal reproduction.
- Whether the issue is a verification bypass (a forged `.lic`/`.machine` file
  or offline proof that this SDK would incorrectly accept as valid), an
  information leak, a denial-of-service via malformed/adversarial input, or
  something else.
- The version (git commit or tagged release) you tested against.

You should receive an initial response within 5 business days. Confirmed
vulnerabilities will be fixed in a private branch and disclosed via a GitHub
Security Advisory alongside the patched release; we will credit reporters
who wish to be credited.

## What Counts as a Vulnerability Here

Given this SDK's actual attack surface (an offline file/proof verifier, not
a server), the highest-severity class of bug is **a verifier that accepts
something it should reject** — for example, a signature check computed over
the wrong bytes, an accepted signature that is not exactly 4627 bytes, an
`alg` or key of another algorithm that is not refused, a signature accepted
under another format's FIPS 204 context string (for example a machine file
accepted by the licence-file verifier), a context chosen from the input
rather than by the function called, a signed validation reply whose
unverified body reaches the caller, or an offline proof that verifies against
a differently-serialized (but semantically equivalent) payload.

## Known, Deliberate Non-Vulnerabilities

The following are intentional design decisions, not bugs, and reports about
them will be closed without action (though corrections/clarifications are
welcome):

- The `.lic`/`.mach` ML-DSA-87 signature is verified over the ASCII/UTF-8 bytes
  of the `enc` field's base64 **string**, not over its decoded bytes
  (`src/checkout/license_file.rs::verify_license_file_at`). This replicates
  the server's signing behaviour exactly; verifying over decoded bytes would
  reject every genuine file.
- Auth is not currently enforced server-side on the license/machine
  validate/check-in endpoints (a server-side gap, not a client-side one) —
  this SDK still always sends its configured credentials for
  forward-compatibility.
- Files, proofs, replies and keys from a server older than the ML-DSA-87
  release are rejected outright with no fallback: an `alg` other than
  `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87` is `UnsupportedAlgorithm`, a
  proof not prefixed `v3.` is malformed, a signature made with an empty or
  another context string does not verify, and a key that is not a 2614-byte
  ML-DSA-87 SPKI cannot be constructed. Refusing them is the fix, not a
  regression: the server no longer signs any other way, and a verifier that
  kept the old algorithms would be a downgrade target.
- A signed validation reply is verified only with the key its `keyid` names,
  and never with a key marked retired: replies are live and signed by the
  active key. A fetched key is live only when its `status` is exactly
  `active` and it has no `retired` time; any other status is not. The other keys of the set are not tried. Verifying files and
  proofs, by contrast, tries every key in the set, retired ones included,
  before decoding; when none verifies the result is `VerificationFailed` with
  the set's own `kid`s, and the unverified payload is never decoded or
  decrypted.
- `SigningKeySet::from_resources` computes each key's `kid` itself and drops a
  row whose served `id` differs, so a mislabelled row cannot stand in for
  another key.
- `CryptoError` deliberately does not distinguish "wrong key" from "tampered
  ciphertext" (`src/error.rs::CryptoError`) — a finer-grained error would be
  an oracle for an attacker probing for valid inputs.
