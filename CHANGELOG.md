# Changelog

All notable changes to this project will be documented in this file.

## [0.11.0](https://github.com/tamga-sh/tamga-rust/compare/v0.10.0...v0.11.0) - 2026-12-28

### Features

- Add verified downloads, installation identity and heartbeat sequence ([#95](https://github.com/tamga-sh/tamga-rust/pull/95)) (b60fa2c)

- Add release listing and reads and the package upgrade check for container images ([#97](https://github.com/tamga-sh/tamga-rust/pull/97)) (910bb0a)



## [0.10.0](https://github.com/tamga-sh/tamga-rust/compare/v0.9.1...v0.10.0) - 2026-12-15

### Bug Fixes

- Offline activation G-INT follow-ups (A39-A45, A47) ([#88](https://github.com/tamga-sh/tamga-rust/pull/88)) (50f6be3)


### Features

- [**breaking**] Add offline activation (requests, bundles, sealed state, trusted time) ([#86](https://github.com/tamga-sh/tamga-rust/pull/86)) (79ade0c)


### Testing

- Sync the offline request vector with the per-kind iat bound (A41) ([#89](https://github.com/tamga-sh/tamga-rust/pull/89)) (fce6558)



## [0.9.1](https://github.com/tamga-sh/tamga-rust/compare/v0.9.0...v0.9.1) - 2026-12-11

### Bug Fixes

- Add a test-only ML-DSA-87 signer and signed-artefact builders ([#84](https://github.com/tamga-sh/tamga-rust/pull/84)) (0443140)



## [0.9.0](https://github.com/tamga-sh/tamga-rust/compare/v0.8.0...v0.9.0) - 2026-12-10

### Features

- Verify signatures with ML-DSA-87 under per-format FIPS 204 contexts ([#82](https://github.com/tamga-sh/tamga-rust/pull/82)) (97e3275)



## [0.8.0](https://github.com/tamga-sh/tamga-rust/compare/v0.7.0...v0.8.0) - 2026-12-04

### Features

- [**breaking**] Read the server's fingerprint provenance and the policy minimum ([#80](https://github.com/tamga-sh/tamga-rust/pull/80)) (c151912)


### Testing

- Pin the returned-bytes bound and the exact cap boundaries ([#78](https://github.com/tamga-sh/tamga-rust/pull/78)) (4e3691f)



## [0.7.0](https://github.com/tamga-sh/tamga-rust/compare/v0.6.2...v0.7.0) - 2026-12-02

### Features

- Detect a machine's hardware fingerprint ([#76](https://github.com/tamga-sh/tamga-rust/pull/76)) (f46e78a)



## [0.6.2](https://github.com/tamga-sh/tamga-rust/compare/v0.6.1...v0.6.2) - 2026-12-01

### CI/CD

- Give the CI workflow a read-only GITHUB_TOKEN ([#71](https://github.com/tamga-sh/tamga-rust/pull/71)) (5aff700)



## [0.6.1](https://github.com/tamga-sh/tamga-rust/compare/v0.6.0...v0.6.1) - 2026-12-01

### Bug Fixes

- Classify BODY_INVALID and SIGNING_KEY_MISSING by code; ask for an unencoded body on signed requests ([#69](https://github.com/tamga-sh/tamga-rust/pull/69)) (0b8b638)


### Testing

- Use the server-regenerated .mach fixtures and drop the legacy no-ids seam ([#68](https://github.com/tamga-sh/tamga-rust/pull/68)) (847c59d)



## [0.6.0](https://github.com/tamga-sh/tamga-rust/compare/v0.5.0...v0.6.0) - 2026-12-01

### Features

- Require license_id and policy_id on every verified .mach; set the real MSRV to 1.85 ([#65](https://github.com/tamga-sh/tamga-rust/pull/65)) (0bd1b7a)


### Miscellaneous

- Make a feat commit bump the minor in release-plz ([#67](https://github.com/tamga-sh/tamga-rust/pull/67)) (9c11007)



## [0.5.0](https://github.com/tamga-sh/tamga-rust/compare/v0.4.0...v0.5.0) - 2026-11-30

### Features

- Security hardening (verify options, pair helper, product pin, signed replies, proof v2) ([#63](https://github.com/tamga-sh/tamga-rust/pull/63)) (9a4d0fd)



## [0.4.0](https://github.com/tamga-sh/tamga-rust/compare/v0.3.5...v0.4.0) - 2026-11-30

### Bug Fixes

- [**breaking**] Ed25519-dalek 3, url 2.5.9, rustix 1.1.6, chrono -> jiff (RUSTSEC-2026-0620/0592/0486/0543) ([#61](https://github.com/tamga-sh/tamga-rust/pull/61)) (bb0d5c9)


### Miscellaneous

- Keep dev builds from filling target/ (incremental off, split-debuginfo off) ([#59](https://github.com/tamga-sh/tamga-rust/pull/59)) (eeb32df)



## [0.3.5](https://github.com/tamga-sh/tamga-rust/compare/v0.3.4...v0.3.5) - 2026-09-12

### Bug Fixes

- Propagate entitlement-metering migration (kind, meter usage, METER_LIMIT_EXCEEDED) ([#51](https://github.com/tamga-sh/tamga-rust/pull/51)) (d7ac491)


## [0.3.4](https://github.com/tamga-sh/tamga-rust/compare/v0.3.3...v0.3.4) - 2026-09-05

### Bug Fixes

- Accept a numeric JSON:API status and default title/detail (a1db939)

- Report no machine once the idempotent activation has rolled it back (dd0fac2)

- Gate the licence-file alg before the signature on every entry point (8de7948)

- Verify against every held key before decoding a byte of enc (cbbe580)


### Documentation

- 19 of 24 validation codes are reachable after the API patch (4ebb00f)

- Fix stale kid-selects-the-key and validate-never-Dead claims (09dcdbc)


### Testing

- Cover the three newly-reachable validation codes in the wire-mock test (511ce65)



## [0.3.3](https://github.com/tamga-sh/tamga-rust/compare/v0.3.2...v0.3.3) - 2026-09-04

### Miscellaneous

- Bump aes-gcm from 0.10.3 to 0.11.1 ([#44](https://github.com/tamga-sh/tamga-rust/pull/44)) (4aace27)



## [0.3.2](https://github.com/tamga-sh/tamga-rust/compare/v0.3.1...v0.3.2) - 2026-08-21

### Bug Fixes

- Canonicalise machine fingerprints before they reach the seat count (00e41c1)

- Read and download release artifacts without leaking the licence key (8702275)

- Drop a fingerprint sort claim that no mutation can falsify (f6fde13)

- Replace two overclaiming artifact comments with what was measured (e788157)

- Refuse a non-http redirectUrl and measure every transport across the hop (7c5f788)



## [0.3.1](https://github.com/tamga-sh/tamga-rust/compare/v0.3.0...v0.3.1) - 2026-08-21

### Bug Fixes

- Stop pinning the install snippet to a version that cannot update (293cb10)



## [0.3.0](https://github.com/tamga-sh/tamga-rust/compare/v0.2.6...v0.3.0) - 2026-08-21

### Bug Fixes

- [**breaking**] Record the breaking surface this release carries (9a86152)


### Documentation

- Name the third path that omits the x-ratelimit-* headers (0478010)


### Features

- Surface the x-ratelimit-* headers on the response-info type (855c676)

- Verify offline files against the key set their kid names (5e51455)



## [0.2.6](https://github.com/tamga-sh/tamga-rust/compare/v0.2.5...v0.2.6) - 2026-08-21

### Bug Fixes

- Align the client with the current tamga-api server contract (a8f8037)

- Correct the "DEAD means the machine was culled" guidance (51bb773)

- Correct the "a dead process row is deleted immediately" claim (3333077)

- Reconcile the stale 14-of-24 ValidationCode counts with the live 16 (bf9973a)

- The heartbeat window is policy-driven, not a hardcoded 600s (24c2676)

- DEAD is not observable from any route this crate calls (f783584)

- Narrow the DEAD-observability claim — checkout can report DEAD (f583c65)

- Cover the three genuinely untested lines this PR added (5193ac6)

- Mark ScopeObject::version and ::checksum #[deprecated] (928ca52)

- Verify the machine files the server actually issues (6d4f870)

- Model the wire shapes the missing read routes return (9ec931f)

- Expose the machine, process, policy and upgrade routes the server has (7ebf823)

- Correct the crate notes this turn's routes made stale (2575d38)

- Correct the write-vs-read heartbeat rule and the fingerprint search scope (631a392)

- Drop the stale 'auto-update is out of scope' line from the gotchas preamble (98671fc)

- Make the fingerprint search licence-scoped only (05e93c0)


### CI/CD

- Run CI on stacked pull requests (039d4cc)



## [0.2.5](https://github.com/tamga-sh/tamga-rust/compare/v0.2.4...v0.2.5) - 2026-08-20

### Miscellaneous

- Correct the stale claim that three SDKs run this crate ([#30](https://github.com/tamga-sh/tamga-rust/pull/30)) (e52b22b)



## [0.2.4](https://github.com/tamga-sh/tamga-rust/compare/v0.2.3...v0.2.4) - 2026-08-18

### Miscellaneous

- Bump actions/create-github-app-token from 2 to 3 ([#27](https://github.com/tamga-sh/tamga-rust/pull/27)) (5c3c9fd)

- Bump thiserror from 1.0.69 to 2.0.20 ([#13](https://github.com/tamga-sh/tamga-rust/pull/13)) (99f6d9c)



## [0.2.3](https://github.com/tamga-sh/tamga-rust/compare/v0.2.2...v0.2.3) - 2026-08-18

### Miscellaneous

- Bound every job and install step with a timeout ([#25](https://github.com/tamga-sh/tamga-rust/pull/25)) (1ac0780)



## [0.2.2](https://github.com/tamga-sh/tamga-rust/compare/v0.2.1...v0.2.2) - 2026-08-18

### Bug Fixes

- Open release PRs with a GitHub App token so required checks run ([#23](https://github.com/tamga-sh/tamga-rust/pull/23)) (8ef10c1)



## [0.2.1](https://github.com/tamga-sh/tamga-rust/compare/v0.2.0...v0.2.1) - 2026-08-18

### Bug Fixes

- Correct SDK documentation and align package metadata (0d7cb1a)



## [0.2.0](https://github.com/tamga-sh/tamga-rust/compare/v0.1.5...v0.2.0) - 2026-08-13

### Features

- [**breaking**] SDK v2 security contract — license-file HKDF, offline format v2, HTTP 429 handling (6605fe6)



## [0.1.5](https://github.com/tamga-sh/tamga-rust/compare/v0.1.4...v0.1.5) - 2026-08-12

### Bug Fixes

- Zeroize derived symmetric keys on drop (56bb511)



## [0.1.4](https://github.com/tamga-sh/tamga-rust/compare/v0.1.3...v0.1.4) - 2026-08-12

### Documentation

- Fix stale scaffold-only status and docs/plans path in CLAUDE.md (507727c)



## [0.1.3](https://github.com/tamga-sh/tamga-rust/compare/v0.1.2...v0.1.3) - 2026-08-11


## [0.1.2](https://github.com/tamga-sh/tamga-rust/compare/v0.1.1...v0.1.2) - 2026-08-11

### Documentation

- Add community health files (CoC, PR template, CODEOWNERS, SECURITY, dependabot, editorconfig) (d59c30d)



## [0.1.1](https://github.com/tamga-sh/tamga-rust/compare/v0.1.0...v0.1.1) - 2026-08-11

### Bug Fixes

- Fix release-plz changelog template and license allowlist (72b1d85)

- Grant pull-requests:read to release-plz-publish (e696374)

- Allow CDLA-Permissive-2.0 for webpki-roots (e5140e8)


This file is managed by [release-plz](https://release-plz.ieni.dev/) and
follows [Conventional Commits](https://www.conventionalcommits.org/); entries
below are generated automatically from commit history on each release PR —
do not hand-edit past entries.
