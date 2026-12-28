//! # tamga
//!
//! Official Rust SDK for [Tamga](https://tamga.sh) — license activation, offline
//! verification, and machine management for Rust applications.
//!
//! ## Shape
//!
//! A single [`client::Client`] built from a [`client::ClientConfig`] exposes every
//! server endpoint (validate, check-in, checkout, machine management,
//! components/processes, entitlements, offline proof) as an async method. In
//! addition, standalone verification functions in [`checkout`] and
//! [`proof_v3`] work with **no network access at all** once the relevant public key
//! material is embedded in the application — this offline-verification path
//! is the core value proposition of this SDK over hand-rolling HTTP calls.
//!
//! ## ML-DSA-87 only
//!
//! Every asymmetric signature Tamga produces is ML-DSA-87 (FIPS 204, pure,
//! hedged): licence files, machine files, the `v3.` offline proof and signed
//! validation replies, all under the account's ML-DSA-87 key (a 2614-byte SPKI
//! DER on the wire, 4627-byte signatures). Each format is signed under its own
//! FIPS 204 context string, and this crate verifies each one under exactly
//! that string, chosen by the function you call and never read from the input:
//!
//! | Format | Context string |
//! |---|---|
//! | licence file (`.lic`) | `tamga/license-file/v1` |
//! | machine file (`.mach`) | `tamga/machine-file/v1` |
//! | offline proof `v3.` | `tamga/offline-proof/v3` |
//! | signed validation reply | `tamga/validation-response/v1` |
//!
//! So a genuine machine file handed to the licence-file verifier (or the other
//! way round) never verifies, even with its `BEGIN` label edited. No other
//! algorithm is supported and there is no fallback: a file, proof or reply
//! made by a server from before the ML-DSA-87 release does not verify. Build
//! the key with [`crypto::ml_dsa::PublicKey::from_base64`] or a
//! [`checkout::key_set::SigningKeySet`].
//!
//! [`checkout::license_file::verify_license_file`] and
//! [`checkout::machine_file::verify_machine_file`] accept only an `alg` of
//! `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87` and enforce
//! the signed `exp` claim against a 60 second clock-skew tolerance, reporting
//! [`error::CheckoutError::Expired`] for a file that has simply run out. See
//! [`checkout::license_file`] for the format, and [`checkout::machine_file`]
//! for the one place the `.mach` wire format differs (a dot-separated
//! encrypted `enc`).
//!
//! Pass a server-derived timestamp to
//! [`checkout::license_file::verify_license_file_at`] or
//! [`checkout::machine_file::verify_machine_file_at`] rather than trusting a
//! local clock the user can wind back.
//!
//! ## Signing-key rotation and the trust anchor
//!
//! Verifying against one embedded public key stops accepting files signed
//! before the account rotated its key. Verify through a
//! [`checkout::key_set::SigningKeySet`] instead, holding the current key and
//! the retired ones ([`checkout::key_set::SigningKeySet::with_retired_public_keys`]):
//! every held key is tried before anything in the file is decoded, and a file
//! no held key verifies is
//! [`error::CheckoutError::VerificationFailed`], carrying the set's own
//! `kid`s. Retired keys verify files and offline proofs, never a signed
//! validation reply, which is live and always signed by the active key. The
//! `kid` of a key is computable locally with [`crypto::ml_dsa::key_id`].
//!
//! **Trust anchor.** A key set fetched at runtime is only trustworthy in a
//! backend the vendor controls. An application installed on a customer's
//! machine or site must verify only against keys compiled into its build
//! ([`checkout::key_set::SigningKeySet::from_public_keys`]) and must never
//! merge fetched keys into that set: a rogue host, a TLS-intercepting proxy
//! or an edited config could then inject the attacker's own key and sign any
//! licence. Rotation is handled by shipping the new public key in a release
//! *before* rotating, and keeping retired keys in the set. A licence key
//! cannot call `GET /signing-keys` in any case (it needs `account.read`);
//! [`Client::signing_key_set`] is for vendor tooling and backends.
//!
//! ## Secure integration
//!
//! The README's "Secure integration checklist" is the minimal correct setup:
//! embedded keys, [`checkout::pair::verify_license_and_machine`] with
//! [`checkout::options::LicenseVerifyOptions`], a product-pinned client,
//! [`response_signature::ResponseSigning`] with `require`, entitlement gating
//! through the signed file, and [`proof_v3::verify_offline_proof_v3`].
//!
//! ## Testing your integration
//!
//! The optional `testing` cargo feature adds a `tamga::testing` module: a
//! throwaway ML-DSA-87 key and builders for licence files, machine files,
//! offline proofs and signed validation replies that this crate's verifiers
//! accept. It is test-only (enable it in `[dev-dependencies]`, never embed a
//! test key in a shipped build) and absent from a default build; see the
//! README's "Testing your integration".
//!
//! ## Rate limiting
//!
//! The server does return `429 Too Many Requests`. It surfaces as
//! [`error::TamgaError::RateLimited`] carrying the parsed `Retry-After` and
//! the response's `x-ratelimit-*` budget headers
//! ([`transport::RateLimitInfo`]); safe requests are retried automatically
//! first — see [`client::ClientConfigBuilder::max_retries`]. Note
//! `x-ratelimit-reset` is an absolute Unix timestamp, not a delay.
//!
//! ## Auth
//!
//! Auth is enforced on every endpoint: a missing or unrecognized credential
//! is `401`, a valid-but-insufficient one `403`. Authenticating with a raw
//! licence key ([`transport::AuthTransport::License`]) additionally requires
//! the licence's policy to set `authentication_strategy` to `LICENSE` or
//! `MIXED`. That column defaults to `'TOKEN'`, under which every
//! licence-key request is refused with `401 LICENSE_NOT_ALLOWED` — a
//! provisioning precondition, not a transient failure. See
//! [`error::LicenseAuthCode`].
//!
//! ## Known server-side gaps
//!
//! Modelled here but not fully live server-side today:
//!
//! - Only 19 of the 24 [`models::validation::ValidationCode`] variants are
//!   reachable; `NOT_FOUND`, `BANNED`, `COMPONENTS_SCOPE_MISMATCH`,
//!   `CHECKSUM_SCOPE_MISMATCH` and `VERSION_SCOPE_MISMATCH` are declared for
//!   forward-compatibility.
//! - [`models::validation::ScopeObject`]'s `version` and `checksum` fields
//!   are refused by the server (`422 SCOPE_NOT_SUPPORTED` fails the whole
//!   validate call), so this crate never sends them. Its other six fields,
//!   `entitlements` and `fingerprint` included, are enforced.
//! - `GET /licenses/{id}/entitlements` ignores `page[after]`: the listing
//!   is capped by `limit` (max 100) and cannot be paginated past it. See
//!   [`client::Client::list_entitlements`].
//! - Freshly created policies report `"DENY_ACCESS"`/`"NO_RESURRECTION"` —
//!   neither is a real variant. See [`models::policy`] for how this crate
//!   normalizes them.
//! - `GET /licenses/{id}` and `GET /licenses/{id}/policy` are **not**
//!   licence-scoped server-side: unlike validate and check-out they never
//!   call the server's `require_license_scope`, so a licence key reads any
//!   licence in the account, `attributes.key` in plaintext included. This
//!   crate exposes both routes because a client needs its own policy to size
//!   a heartbeat interval; it cannot narrow what the server returns, and does
//!   not claim to.
//! - `GET /releases/actions/upgrade` answers `204 No Content` for two
//!   different situations and deliberately does not distinguish them — see
//!   [`client::UpgradeCheck::NoUpdateOffered`].
//! - `policies.check_in_interval` stores `daily`/`weekly`/`monthly`/`yearly`
//!   (a `CHECK` constraint admits nothing else), while the server's own
//!   overdue calculation matches on `day`/`week`/`month`/`year` and so always
//!   falls through to its 30-day default. Both spellings decode here; see
//!   [`models::policy::CheckInInterval`].
//! - The machine collection is the one **offset**-paginated route this crate
//!   calls; every other listing is keyset. See [`models::page`].
//!
//! ## Artifacts and the download redirect
//!
//! `Role::LicenseToken` already held `artifact.read`, so
//! [`Client::list_release_artifacts`] and [`Client::get_artifact`] were
//! always reachable with a licence key. The blocked half was fetching the
//! bytes: the server granted `artifact.download` to that role only recently,
//! and until then [`Client::artifact_download_url`] would have been `403`.
//! Create, update, delete and upload are **not** modelled — those
//! permissions are absent from the role, so a licence key cannot reach
//! them.
//!
//! The download action answers `303 See Other` to a short-lived presigned
//! storage URL by default. This crate never lets that redirect be followed
//! with a credential attached: it sends `?redirect=false` and issues the
//! request on a redirect-disabled client, then hands back the URL for an
//! **unauthenticated** fetch. [`Client::download_artifact`] does that fetch
//! and takes a required `max_bytes` ceiling, since the server admits uploads
//! up to 1 GiB. Treat the presigned URL as a bearer capability and keep it
//! out of logs.
//!
//! A `403` from the download action is not necessarily an auth problem: it
//! enforces the owning release's access gate (distribution strategy,
//! suspension, expiry, entitlement) on top of the permission, so a CLOSED
//! release's binary is refused to a caller in perfect standing. The listing
//! and show routes do not apply that gate, so metadata reading while the
//! download is refused is the expected shape of it.
//!
//! ## Fingerprints
//!
//! The server stores `fingerprint TEXT NOT NULL` with no normalisation,
//! unique per `(license_id, fingerprint)` — so `"ABC-123"`, `"abc-123"` and
//! `" ABC-123 "` are three machines on three seats.
//! [`fingerprint::compute`] canonicalizes caller-chosen labelled components
//! into one stable string first. It reads no hardware identifiers — what
//! identifies a machine is a product decision — and it deliberately performs
//! no Unicode normalisation, because a rule the eight Tamga SDKs cannot
//! implement identically would yield two fingerprints for one machine
//! depending on which SDK the application used.
//!
//! For callers who would rather have the SDK pick, [`fingerprint::hardware`]
//! (feature `hardware-fingerprint`, on by default) reads one hardware
//! identifier by a fixed order and hashes it with the account UUID —
//! [`client::Client::detect_fingerprint`] — without spawning a process or
//! sending any raw value anywhere.
//!
//! ## Heartbeat scheduling
//!
//! This crate ships no heartbeat scheduler — starting a background task on a
//! caller's behalf is a decision that belongs to the embedding application.
//! It does supply the number that task needs:
//! [`client::Client::effective_heartbeat_window`] reads
//! `policy.heartbeat_duration` off the licence's policy, and
//! [`client::Client::recommended_heartbeat_interval`] divides it by
//! [`models::policy::HEARTBEAT_INTERVAL_DIVISOR`]. Do not derive an interval
//! from `next_heartbeat_at` on a ping response: that field is computed
//! against the 600s fallback on precisely the routes a scheduler calls.

// Promoted from `warn` to `deny` once doc coverage across the public API
// was complete — a genuinely undocumented public item is now a build
// failure, not a silent gap.
#![cfg_attr(not(test), deny(missing_docs))]
// The crate's only `unsafe` code is the Windows and macOS hardware readers
// (`fingerprint/hardware/{windows,macos}.rs`), which opt back in with a
// module-level `allow`. Denying it here keeps any other file from growing an
// `unsafe` block without that being a visible, reviewable exception.
#![deny(unsafe_code)]

pub mod checkout;
pub mod client;
pub mod crypto;
pub mod error;
pub mod fingerprint;
pub mod installation;
pub mod models;
pub mod offline;
pub mod proof_v3;
pub mod response_signature;
// Compiled for this crate's own unit tests and, publicly, under the `testing`
// feature. A default build contains none of it.
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod transport;

// Re-exports of the crate's most commonly used public API surface.
pub use client::{Client, ClientConfig};
pub use error::TamgaError;
