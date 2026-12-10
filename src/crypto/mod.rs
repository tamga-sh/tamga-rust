//! Cryptographic primitives only — no HTTP, no PEM parsing, no protocol
//! knowledge. `src/checkout/` owns the PEM-envelope format and orchestrates
//! calls into this module.
//!
//! This separation is what lets a future C consumer re-export these primitives
//! independently if it wants raw verify functions without the full HTTP
//! client.
//!
//! Module layout:
//!
//! - [`ml_dsa`] — ML-DSA-87 (FIPS 204) verify with a per-format context
//!   string, the only asymmetric signature Tamga produces or accepts, built on
//!   aws-lc through `aws-lc-sys`: licence files, machine files, the `v3.`
//!   offline proof and signed validation responses all use it. Also the `kid`
//!   derivation.
//! - [`aes_gcm`] — AES-256-GCM decrypt, shared by both checkout file formats.
//! - [`hkdf`] — HKDF-SHA256 key derivation for both offline file types.
//!   Licence files used a zero-pad transform before format v2; the module that
//!   implemented it was deleted rather than deprecated, so no caller can opt
//!   back into the weaker derivation.

pub mod aes_gcm;
pub mod hkdf;
pub mod ml_dsa;
