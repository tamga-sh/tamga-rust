# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`tamga-rust` is the official Rust SDK for Tamga (license activation, offline verification, machine
management). Single crate, published to crates.io as the bare name `tamga`. It is priority 1 of the
8-repository SDK index and the **reference implementation** for the whole SDK program.

That word no longer means "the code the others run". It used to: `tamga-c` exposed this exact crate
through a C ABI, and `tamga-java`/`tamga-swift` bound to `tamga-c` in turn. All three went native —
Java and Swift on 2026-08-12, `tamga-c` in its v1.3.0 — so **no repository depends on this crate any
more**. What it is instead is the implementation every other SDK is checked *against*: the offline
fixtures the other repos ship are run through this crate's verifier before being committed, so a
divergence here still surfaces everywhere, just as a conformance failure rather than as a shared
bug. Correctness in `src/crypto/` and `src/checkout/` is still the highest-priority concern in this
repository — see the GOTCHAS section below before touching either.

Protocol spec: the Tamga API protocol specification is the authoritative source for every field
name, endpoint, and enum value this crate implements against. It is generated from the running
server, so where any other description of the wire format disagrees with it, the specification
wins.

**Current state: implemented and tested** — client/transport, license
validation/check-in/checkout, machine checkout/management/offline proof, components/processes,
entitlements, error model. All cryptographic code has passed a dedicated `security-reviewer`
pass — read the GOTCHAS section below before touching anything in `src/crypto/` or
`src/checkout/` regardless. Published on crates.io as `tamga` (v0.1.1), with real CI/release
automation exercised end-to-end.

## Architecture

```
tamga-rust/
├── Cargo.toml                       # edition = "2021", rust-version = "1.89"
├── rust-toolchain.toml              # channel = "stable", components = [rustfmt, clippy]
├── clippy.toml                      # msrv = "1.89"
├── deny.toml                        # advisories/licenses/bans — rsa crate banned (RUSTSEC-2023-0071)
├── rustfmt.toml
├── release-plz.toml
├── .github/workflows/{ci,release}.yml
├── src/
│   ├── lib.rs                       # crate root; re-exports; crate docs
│   ├── client.rs                    # Client, ClientConfig; every endpoint method lives here
│   ├── transport.rs                 # AuthTransport (5 variants), headers
│   ├── error.rs                     # TamgaError, JsonApiError, typed error codes
│   ├── models/                      # license, validation, machine, entitlement, policy,
│   │                                #   page (offset), release, health
│   ├── crypto/                      # ml_dsa (ML-DSA-87 via aws-lc-sys), aes_gcm, hkdf — primitives only
│   ├── checkout/                    # license_file.rs (.lic), machine_file.rs (.mach), options.rs, pair.rs
│   ├── fingerprint/                 # compute (v1 canonical hash), FingerprintInput, hardware/ (feature
│   │                                #   `hardware-fingerprint`: Detector + per-OS readers, tamga-hw-v1)
│   ├── proof_v3.rs                  # v3. offline proof: ML-DSA-87, signed iat + licence/product binding
│   └── response_signature.rs        # RFC 9421 subset: signed validation replies (meta.signed envelope)
├── tests/fixtures/                  # ml-dsa/ = the server's ML-DSA-87 vectors; machine-file-ml-dsa/ (verify-only)
└── examples/                        # validate_license.rs, verify_license_file.rs
```

**No workspace, single crate** — this is a thin HTTP client + verifier, not a multi-slice server; it
has no reason to split into a workspace at this scope (contrast with the Tamga API server, which is
also a single crate but a much larger one).

**`crypto/` holds primitives only** — no HTTP, no PEM parsing, no protocol knowledge. `checkout/`
owns the PEM-envelope format and orchestrates calls into `crypto/`. This separation is what lets
`tamga-c` re-export the crypto primitives independently of the full HTTP client.

**`client.rs` is the single home for every endpoint method** — no `src/features/<slice>/` VSA layout
like the Tamga API server. Split into `client/` submodules only if it exceeds ~800 lines in practice.

## Dev Commands

```bash
cargo build                                                 # build
cargo test                                                  # run tests
cargo fmt / cargo fmt --check                                # format / format check
cargo clippy --all-targets --all-features -- -D warnings     # lint — note --all-targets, plain `cargo clippy` misses test-only lints
cargo llvm-cov nextest --lcov --fail-under-lines 80          # coverage gate (what CI runs)
cargo deny check                                             # license/advisory/ban policy — not run by `cargo test`, run it explicitly
cargo doc --no-deps --open                                   # build + view docs locally
```

No `just`, no Docker Compose, no local Postgres — this is a client SDK. Integration tests mock the
HTTP layer (`wiremock`); they never need a live Tamga API instance except when regenerating
`tests/fixtures/*.lic`/`*.mach` files, which do require one.

## GOTCHAS

Pulled from the Tamga API protocol specification → "Known Server-Side Gaps", filtered to what
actually touches this repo.
Read the full list there before scoping new SDK work — most of it (Analytics, EE Environments/Event
Logs/SSO) is out of scope for this SDK entirely. Auto-update no longer is: the upgrade check is
exposed as `Client::check_for_upgrade` — see the first bullet for the trap in its `204`.

- **The upgrade-check endpoint works now, and `204` means two different things.**
  `GET /releases/actions/upgrade` used to 500 on every call — its query selected seven columns
  `releases` never had and joined three tables that were never created. That is fixed server-side,
  and `Client::check_for_upgrade` now exposes it. **Do not read `204 No Content` as "you are
  current".** `upgrade_release.rs` returns it in two situations: no newer release exists (`:62-63`),
  and a newer release *does* exist but this licence expired under a policy that stopped its builds
  (`:88-100`). The server's own comment gives the reason — a denial in the second case would leak
  "a newer version exists but you cannot have it" — so the two are deliberately indistinguishable
  on the wire. `UpgradeCheck::NoUpdateOffered` is named for what can honestly be said: *no update
  is available to you*. A **suspended** licence is a third outcome and is a `403`, not a `204`.
- **429 is live; handle it.** Credential-accepting endpoints run on a per-IP budget (5 req/s by
  default) that a heartbeat timer reaches easily. `TamgaError::RateLimited` carries the server's
  `Retry-After`. Safe requests (`GET`, plus the licensing `actions/*` `POST`s) retry automatically
  with capped backoff; creates deliberately do not, because repeating an activation can burn a
  second seat. The limiter buckets per `(caller, route pattern)`, and with proxy headers untrusted
  a whole fleet shares one bucket per route — `ping-heartbeat` and `reset-heartbeat` therefore
  *must* stay on the retryable-suffix list. Neither ends with `/actions/ping` (that is the process
  ping route), so a suffix list without them silently drops throttled heartbeats until the machine
  is stranded at `DEAD` (and culled outright, on a `require_heartbeat` policy).
- **Model all 23 `ValidationCode` variants; 18 are live.** Reachable: `VALID`, `SUSPENDED`,
  `EXPIRED`, `OVERDUE`, the four `*_SCOPE_MISMATCH`es for product/policy/user/environment,
  `FINGERPRINT_SCOPE_MISMATCH`, `ENTITLEMENTS_MISSING`, `TOO_MANY_MACHINES`, `TOO_MANY_CORES`,
  `TOO_MUCH_MEMORY`, `TOO_MUCH_DISK`, `TOO_MANY_PROCESSES`, plus — since the API
  patch — `TOO_MANY_USERS` (every validate endpoint) and `HEARTBEAT_NOT_STARTED`/`HEARTBEAT_DEAD`
  (a `scope.fingerprint` match under a `require_heartbeat` policy). Unreachable (5): `NOT_FOUND`
  (the handler short-circuits to HTTP 404), `BANNED` (no banning feature),
  `COMPONENTS_SCOPE_MISMATCH` (no `scope.components`), `CHECKSUM_SCOPE_MISMATCH` and
  `VERSION_SCOPE_MISMATCH` (structurally: the scope fields are refused with
  `422 SCOPE_NOT_SUPPORTED` first). The decoder is a hand-written `Deserialize` with an
  `Unknown(String)` catch-all — not `#[serde(other)]`, which cannot keep the string.
  **`TOO_MANY_USES` was removed** by the entitlement-metering migration
  (2026-09-12): the global `licenses.uses`/`max_uses`/`policies.max_uses`
  counter it reported on no longer exists on the wire, replaced by named,
  per-entitlement meters (`kind: "meter"` on `EntitlementAttributes`,
  `max_value`/`current_value` on `LicenseEntitlementAttributes`, and
  `Client::increment_entitlement_usage`/`decrement_entitlement_usage`/
  `reset_entitlement_usage`, refusing with `422 METER_LIMIT_EXCEEDED` —
  `TamgaError::MeterLimitExceeded`, not folded into `LimitExceededCode` since
  there is no validate-time twin for a meter cap). This was shipped as a
  **patch** release by deliberate override — see the release-plz gotcha
  below and `docs/entitlement-metering-migration.md`.
- **The five over-limit outcomes have create-time twins.** `POST /machines` runs the
  machine/core/memory/disk checks through the policy's overage strategy: a permissive strategy
  creates the row and defers the limit to validation, a strict one refuses with `422`
  `MACHINE_LIMIT_EXCEEDED` / `CORE_LIMIT_EXCEEDED` / `MEMORY_LIMIT_EXCEEDED` /
  `DISK_LIMIT_EXCEEDED`. Both shapes have to be handled; `error::LimitExceededCode` normalizes the
  `422` onto the matching `ValidationCode`, and `Client::activate_machine` keeps the
  create→validate→rollback path for the permissive case. Do not delete anything on the create-time
  path — no row was created, and the machine holding the seat is somebody else's.
- **Machine `memory` and `disk` are megabytes, not bytes.** They feed the licence's
  `machines_memory_count`/`machines_disk_count` totals. A caller reporting 16 GiB as
  `17179869184` inflates the total by ~10^6 and trips `MEMORY_LIMIT_EXCEEDED` on the next
  activation against that licence.
- **`ScopeObject` has 8 fields; 6 are enforced and 2 are refused.** `product`, `policy`, `user`,
  `environment`, `fingerprint` and `entitlements` are all checked server-side now. `version` and
  `checksum` return `422 SCOPE_NOT_SUPPORTED` — deliberately, because neither has anything
  server-side to compare against, and a scope that silently passes is worse than one that is
  missing: it gets relied on. That `422` fails the *whole* validate call, so the SDK skips
  serializing both fields: a caller that still sets one degrades to an unscoped validate rather
  than to no validate at all. Because that degradation is silent, both fields also carry
  `#[deprecated]` — the compiler is the only thing left that can tell a caller their constraint
  is being discarded. Test fixtures that set them deliberately need `#[allow(deprecated)]`. `scope.entitlements` takes entitlement **codes**, not UUIDs, and is
  satisfied by inherited rows as well as direct ones.
- **`page[after]` is inert on `GET /licenses/{id}/entitlements`.** The listing unions direct and
  policy-inherited rows, so no single keyset cursor describes it and the server applies no cursor
  predicate; `limit` (default 25, max 100) is the only bound and there is no `meta`/`links` to
  signal truncation. Never loop on that route — the same first page comes back forever. The
  cursor on `GET /machines/{id}/components` is real and does advance; do not "fix" both together.
  The list rows also carry an `inherited` flag the item route knows nothing about: an inherited
  entitlement 404s on `GET .../entitlements/{id}`, so list-then-get-each is not a valid pattern.
- **`reset-heartbeat` and `generate-offline-proof` are role-gated, not permission-gated.** Both
  answer `403` for every `LicenseToken` caller, i.e. every raw licence-key client, no matter what
  permissions the key holds. `reset-heartbeat` is the server's only way to unstick a wedged
  heartbeat job, so an embedded client has no recovery path there — it needs a back-office
  credential.
- **`DEAD` does not mean the machine was culled — keep pinging it.** `Machine::heartbeat_status*`
  derives the state purely from `last_heartbeat_at` versus the window and never consults
  `require_heartbeat`, while the cull job early-returns on `!policy.require_heartbeat` and its
  claim query filters on `AND p.require_heartbeat`. That column is `NOT NULL DEFAULT FALSE`, so on
  a default policy **nothing is ever culled**: a machine reports `DEAD` forever with its row, and
  the seat it holds against the licence, still in place. Pinging such a machine revives it — the
  update is a bare `SET last_heartbeat_at = NOW()` with no resurrection check.
- **…but no *ping* can report `DEAD`, so do not frame the rule around seeing it there.**
  `ping-heartbeat` writes `last_heartbeat_at = NOW()` and then computes the status from that same
  timestamp (`heartbeat_status_within`, `machines/model.rs:124-146`), so the age is ~0 and it
  answers `ALIVE`/`RESURRECTED` every time; `reset-heartbeat` nulls the column and answers
  `NOT_STARTED`; `POST /machines` never sets it and answers `NOT_STARTED`; and `validate` constructs
  `HEARTBEAT_DEAD` only for a `scope.fingerprint` match under a `require_heartbeat` policy. **Checkout
  is the exception and `DEAD` is genuinely reachable there:** `check_out_machine.rs:114` and
  `generate_offline_proof.rs:38` both resolve via `queries::find_by_id` — a policy-joined read of a
  row nobody just wrote — then serialize with `MachineResource::from`. In this crate
  `verify_machine_file` returns a `MachineResource`, and `Client::generate_offline_proof` returns
  one directly, so both surface `heartbeat_status` and it can be `DEAD`. Consequences: **never stop
  the ping loop on a status** (the rule stands and never needed `DEAD` to justify it), the only
  terminal signal is a `404 NOT_FOUND`, and no `DEAD` branch belongs against a *ping* response —
  put it on the checkout path instead. `Client::get_machine` and `Client::list_machines` carry it
  for the same reason and are now exposed, so a `DEAD` branch against either of those is live code
  too.
- **The durable rule is not write-vs-read: `PATCH /machines/{id}` is a write that *can* report
  `DEAD`.** The bullet above used to generalise to "a write response can never say `DEAD`", and
  `update_machine` is the counterexample. Its `UPDATE` touches `name`/`ip`/`hostname`/`platform`/
  `cores`/`memory`/`disk`/`metadata` and never goes near `last_heartbeat_at`, so
  `heartbeat_status_within` judges a timestamp as old as it was before the call and the verdict is
  genuine. State the rule as: **a response cannot say `DEAD` only when the server derived the
  status from a `last_heartbeat_at` that same request just wrote** — ping, reset, create. Nothing
  else is exempt.
  `next_heartbeat_at` splits *differently* on the same route: `queries::update`'s
  `RETURNING` list selects no `policy_heartbeat_duration` (`#[sqlx(default)]` leaves it `None`), so
  the deadline there is on the 600s fallback even though the status is real. Two fields, two
  different splits, one route — do not collapse them.
- **Processes are never reaped — a registered process leaks its slot.** `process_process_heartbeat`
  and `find_and_claim_dead_processes` implement the 30s window and the delete-on-expiry sweep, but
  a `grep` over the server tree finds two hits for each: their own definitions, and no call sites.
  `scheduler.rs`'s `TICKS` wires only the machine side (`cull_dead_machines` →
  `find_and_claim_dead_machines` → `process_machine_heartbeat`); there is no process tick. So the
  observable behaviour is the opposite of what the code reads like: no process is ever marked dead,
  `process.heartbeat.dead` is never emitted, and no row is ever deleted. `create_process` increments
  the licence's `machines_process_count` and nothing decrements it on its own, so a leaked process
  holds its slot against `max_processes` forever. Only an explicit
  `DELETE /v1/accounts/{account_id}/processes/{process_id}` releases it — that route **does** exist
  server-side, decrements the counter, and is now `Client::delete_process`
  (`Client::delete_machine_processes` for a machine's whole set). Pair every `create_process` with
  one on a shutdown path that actually runs; there is no `Drop`-based equivalent, because `Drop`
  cannot be `async`. Same defect class as the `DEAD` bullet above: a claim that is true of code
  that never runs.
- **The heartbeat window is policy-driven, and this crate can now read it.** `heartbeat_duration`
  is not inert: `Policy::effective_heartbeat_duration_secs`
  (`tamga-api/src/features/policies/model.rs:262-264`) returns the policy value and uses 600s only
  as the null fallback, and the cull job's claim query selects on
  `COALESCE(p.heartbeat_duration, 600)` (`tamga-api/src/workers/machine_jobs.rs:213`).
  `Client::effective_heartbeat_window` fetches it via `GET /licenses/{id}/policy` — one call at
  startup, not one per tick — and `Client::recommended_heartbeat_interval` divides it by 3. The
  licence resource still carries no policy relationship, so the licence id is the way in.
  `next_heartbeat_at` is still **not** a workaround: the policy join exists only on the read
  queries, so on the create / ping-heartbeat / reset-heartbeat responses it is always
  `last_heartbeat_at + 600s`. `MachineAttributes::observed_heartbeat_window` recovers the genuine
  window, but only from a response the server built from a read. This crate still ships no
  scheduler; starting a background task belongs to the embedding application.
- **Auth is enforced everywhere.** A missing credential is `401`, an insufficient one `403`; the two
  are distinct states and must not be conflated in error handling. A licence key is scoped to its
  own licence — validating or checking out someone else's returns `403`. Authenticating with a
  licence key also requires the policy's `authentication_strategy` to be `LICENSE` or `MIXED`; the
  default `TOKEN` yields `401 LICENSE_NOT_ALLOWED`, which is a provisioning matter, not an SDK bug.
  `NONE` is a fourth legal value and behaves like `TOKEN` at this gate. Two more `401`s come from
  the same gate: `LICENSE_SUSPENDED`, and `LICENSE_EXPIRED` when the policy's
  `expiration_strategy` is `REVOKE_ACCESS` (the fourth legal value there — under the other three an
  expired licence still authenticates and the expiry surfaces at validate). None of the three is
  retryable; `error::LicenseAuthCode` classifies them.
- **Policy defaults reference non-existent enum variants.** Freshly-created policies report
  `overage_strategy: "DENY_ACCESS"` and `heartbeat_resurrection_strategy: "NO_RESURRECTION"` — neither
  is a real variant of `OverageStrategy`/`HeartbeatResurrectionStrategy`. Both silently behave as
  the "no restriction" variant (`NO_OVERAGE`/`NO_REVIVE`) server-side. Model these two fields as open
  string newtypes, not closed enums, and treat any unrecognized value as "no restriction" to match
  actual behavior — do not trust the literal default string.
- **`GET /machines` is offset paginated; every other listing here is keyset.** The machine
  collection runs through the server's shared list-query layer (`shared/list_query.rs`): it takes
  `page[number]`/`page[size]` and answers with `meta.page{number,size,total,totalPages}`. It has no
  `page[after]`, and sending one is silently ignored — the same failure mode the entitlements
  listing already has, reached from the opposite direction. `models::page::OffsetPage` is a
  separate type from the synthetic cursor on `list_components`/`list_machine_processes` precisely
  so the two cannot be confused. There is also **no `filter[fingerprint]`**: the only
  fingerprint-aware parameter is `filter[q]`, a case-insensitive `ILIKE '%term%'` across `name`,
  `hostname` and `fingerprint`, so an exact match has to be made client-side
  (`Client::find_machine_by_fingerprint` does).
- **`FINGERPRINT_TAKEN` is scoped by `machine_uniqueness_strategy`, not always by licence.**
  `machines/service.rs:52-91` picks one of three duplicate checks: `UNIQUE_PER_LICENSE` (the
  default), `UNIQUE_PER_POLICY` or `UNIQUE_PER_ACCOUNT`. Under the wider two, the machine holding
  the fingerprint can belong to a **different licence**, and handing it back to the caller as
  "already yours" would defeat the anti-seat-sharing check those scopes exist for. That is why
  `Client::activate_machine_idempotent` resolves the conflict with a licence-scoped lookup and
  re-raises the original `409` when the lookup finds nothing.
  Scoping the lookup costs nothing, because all three strategies' `EXISTS` checks include the
  caller's own licence rows: `UNIQUE_PER_LICENSE` matches `license_id` directly,
  `UNIQUE_PER_POLICY` joins the licences sharing the policy (the caller's among them), and
  `UNIQUE_PER_ACCOUNT` covers everything. A genuine re-activation therefore raises the conflict —
  and is found by the scoped search — under all three. Widening the search adds exactly the
  cross-licence case the wider strategies exist to refuse, and returning such a machine would have
  the client heartbeat and check out a machine its licence does not own while its own
  `machines_count` stayed at zero, with no `license_id` on the resource to reveal it.
- **`policies.check_in_interval` has two lowercase spellings and only one is storable.** The
  column's `CHECK` constraint and `policies::enums::CHECK_IN_INTERVALS` admit exactly
  `daily`/`weekly`/`monthly`/`yearly`, which is what a `GET` returns. The server's own overdue
  calculation (`licenses/validate_license.rs:394-400`) matches on `day`/`week`/`month`/`year`,
  which the constraint makes unstorable, so every configured cadence falls through its `_ => 30`
  default. `CheckInInterval` decodes both spellings; modelling only the nouns made every real
  policy fail to deserialize *as a whole resource*, since a closed enum inside `Option<T>` errors
  rather than yielding `None`.
- **`GET /licenses/{id}` and `GET /licenses/{id}/policy` are not licence-scoped.** Neither handler
  calls `require_license_scope` — the check that confines a licence key to its own licence on
  validate and check-out. Both are gated on `license.read` only, which the `LicenseToken` role
  holds, so a licence key reads any licence in the account with `attributes.key` in plaintext.
  Reported upstream. The SDK exposes both anyway (a client needs its own policy to size a
  heartbeat interval) and must never describe them as scoped. **No machine route calls
  `require_license_scope` either**, and `Role::LicenseToken` holds `machine.read`,
  `machine.update` *and* `machine.delete` — so a licence key can read, patch and delete any machine
  in the account. That is an extension of the same upstream issue; do not attempt a client-side
  fix, and do not word any doc as if the surface were scoped.
  A machine resource carries `license_id`/`policy_id` since 2026-09-06
  (`machines/serializer.rs`), and a `.mach` signs them. `verify_license_and_machine` is how to prove a
  `.mach` belongs to a licence; against an older server, `filter[license]` is still the only way.
- **A licence key cannot call `GET /policies/{id}`.** `PolicyResourcePolicy::can_read` requires
  `policy.read`, and `Role::LicenseToken`'s fixed permission set does not include it. Permissions
  are *intersected* with the token's (`effective_permissions`), so no configuration adds it back.
  `Client::get_license_policy` reaches the identical resource through `license.read`, which the
  role does hold — that is the route an embedded client uses.
- **`/v1/health` must be called without credentials.** The route is public
  (`require_auth.rs:53`) and bypasses the host-header check (`host_auth.rs:23`), but
  `require_authentication` resolves the request's credential *before* consulting its public-route
  list, and in **singleplayer** mode `extract_account_id` falls back to the configured account even
  for a path with no `{account_id}` segment. So a licence key the policy's
  `authentication_strategy` refuses returns `401 LICENSE_NOT_ALLOWED` from `/v1/health` too,
  destroying the one diagnostic the route exists for. `Client::health` therefore sends no
  `Authorization` header and no `?token=` — the single deliberate exception to this crate's
  "always send credentials" rule.
- **Validation replies can be signed (RFC 9421 subset, ML-DSA-87), on request, in the body.** The
  three validation endpoints sign the reply when the request carries
  `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="…"`. A signed `2xx` body is exactly
  `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}` (the original body
  std-base64 in `body`); there are no signature headers any more, because ~6 KB of base64 overflows a
  proxy's response-header buffer. `response_signature.rs` parses the envelope strictly (serde
  `deny_unknown_fields`, which also refuses a duplicated key), verifies with the key the `keyid`
  names **only** (no fallback to the rest of the set, unlike files and proofs), under the context
  `tamga/validation-response/v1`, and returns the decoded inner body; the unverified body never
  reaches a caller. `ClientConfig::response_signing` switches it on for every validation call. A
  body without `meta.signed` is unsigned and passes through unless `require` is set; one with it is
  always verified; a non-2xx is an ordinary API error. `quick_validate`'s flat body carries `ts` at
  the top level, not under `meta`. Contract: `tamga-api/docs/sdk.md` §2a; vectors (version 4) in
  `tests/fixtures/ml-dsa/response-signature.json`.
- **`Tamga-Environment` is opt-in per client** (`Client::with_environment`). It is an EE feature
  (`402 EE_REQUIRED` on CE) added by `request_on`, so it reaches every account request and never the
  presigned download or `/v1/health`.
- **Verified downloads fail closed.** `download_artifact_to`/`_to_path` download nothing without a
  SHA-256/384/512 checksum, use their own client (no total timeout, no redirects, no credential) and
  report success only after size and digest match. `download_artifact` still buffers and does not
  verify.
- **Installation identity and heartbeat sequence** (`src/installation.rs`) share one record behind
  the offline `StateBackend`. The sequence is sent only for the machine it was issued to; the boot
  nonce is per process and never stored; a corrupt record is never replaced.
- **`x-ratelimit-*` IS set — the old "CORS allowlist only" note was wrong.** The rate-limit
  middleware attaches all **four** headers (`limit`, `remaining`, `reset` and `window`) to the
  response it is about to return, on the throttled `429` and on the requests it lets through alike
  (`shared/rate_limit/middleware.rs:140-143`); `router.rs:123-126` merely *exposes* the same four
  to browsers. Two live paths skip the block entirely — a deployment with no rate limiter
  configured (`middleware.rs:94`) and an `OPTIONS` preflight (`:99-101`) — and it is installed
  with `route_layer` rather than `layer` (`router.rs:62-66`), so an unmatched path 404s without it
  ever running. Hence every field is `Option`: all-`None` means *no information*, never
  "unlimited", and a caller that reads a missing `remaining` as `0` throttles itself against a
  server that is not limiting it. `x-ratelimit-reset` is an
  **absolute Unix timestamp**; `Retry-After` is the same wait as a delta, derived from it at
  `:147`. Sleeping for `reset` parks the caller for decades — use
  `RateLimitInfo::seconds_until_reset`. Reachable on `TamgaError::RateLimited`'s `response_info`.
  ⚠️ `ResponseInfo` is still **not** attached to successful responses or to non-`429` API errors in
  this crate, so proactive backoff off `remaining` is not possible yet; that needs every method's
  return type to change and is deliberately not in scope here.
- **`kid` is SHA-384 over the account's SPKI DER, and everything is signed by ML-DSA-87.** The
  claim is the first 8 bytes of that hash, lower-case hex (`crypto::ml_dsa::key_id`), and
  `GET /signing-keys` publishes only `ml_dsa_87` keys (a row of any other algorithm is skipped when
  building a key set, and so is a row whose `id` is not the `kid` computed from its key). The
  key-set verifiers for files and proofs try every held key against the signature first; when none
  verifies they return `VerificationFailed { trusted_kids }` without decoding or decrypting
  anything — do not reinstate the kid-selects-the-key order, or a "decode to read the kid and label
  the failure" step (that was `UnknownSigningKey`, removed in 0.9, as in the JS and Python SDKs). Signed validation
  replies are the one place the `keyid` selects the key, because the contract says so, and there a
  key marked retired is never used (`SigningKeySet::find_active`; a fetched key is live only for
  `status == "active"` with no `retired` time, an allowlist): replies are live and signed by
  the active key, while files and proofs may predate a rotation and accept retired keys.
- **A licence key cannot call `GET /signing-keys` either.** Same shape as the `GET /policies/{id}`
  bullet above — `AccountPolicy::can_read` requires `account.read` and `Role::LicenseToken`'s fixed
  permission set (`shared/authz/mod.rs:236-261`) does not include it, so `403` for every raw
  licence-key caller. Unlike the policy case there is **no** equivalent route reachable through a
  permission the role does hold, so an embedded client has to pin the public keys at build time
  (`SigningKeySet::from_public_keys`) or proxy the call. Do not word `Client::signing_key_set` as
  if an embedded client could call it.
- **Trust anchor: customer-side apps verify only against keys compiled into the build.** A key
  set fetched at runtime is trustworthy only in a backend the vendor controls; merging fetched keys
  into an installed application's set lets a rogue host, a TLS-intercepting proxy or an edited
  config inject the attacker's key and sign any licence. Rotation = ship the new public key in a
  release *before* rotating, keep retired keys. Never present "pinned in the binary" and "fetched
  from `/signing-keys`" as equivalent, and never advise "on a verification failure, fetch again" to
  a client app (vendor backends only). `tests/trust_anchor_docs.rs` guards the wording.
- **One account, one signing key set, many products.** A licence file of product A verifies in
  product B unless the caller says which product it expects: `LicenseVerifyOptions::expected_product_id`
  offline, `ClientConfig::product_id` online. The offline verifiers also enforce, always: plain
  `.lic` key compare, plain `.mach` fingerprint compare, `iat` not in the future, licence
  `suspended`/`expiry` (`enforce_license_state`).
- **`.mach` ids are required on every verified file.** `license_id`/`policy_id` stay `Option` on
  the model (online replies) but every public verifier refuses a `.mach` without them (payload
  error); there is no code path that skips this. Files built with the test signer (`tests/common`) cover the
  missing/null/malformed id cases (`tests/machine_ids_required.rs`).
- **`activate_machine` fails closed.** Any verdict other than `VALID` deletes the machine it just
  created and returns `TamgaError::ActivationRefused` (a failed delete is
  `ActivationRollbackFailed`); `auto_delete_on_overage` is ignored. `HEARTBEAT_NOT_STARTED` is the
  one exception (keeps the machine, returns `Ok`): a fresh machine cannot have pinged yet.
- **Validation replies are bound to the request body (contract A5, 2026-12-01).** A request with a
  body gets the 5-component `signature_input` and a sixth base line `"content-digest";req`,
  recomputed from the exact bytes sent (`send_validation` serialises once; never compress the
  request); a body-less request (quick-validate) gets the 4-component form; the other form is
  refused. Vectors: `tests/fixtures/ml-dsa/response-signature.json` (version 4, 11 cases).
- **B3 check order:** signature, encryption, decode, shape, key, product/policy, exp/iat, state,
  entitlements. Entitlements match exactly and case-sensitively. The scope assertion is
  fail-closed (an absent `product_id`/`policy_id` under a set scope is a mismatch).

## Hardware fingerprint (`src/fingerprint/hardware/`)

- Contract and vectors: `docs/plans/2026-12-02-hardware-fingerprint/` in the SDK workspace; the frozen
  vectors are copied byte for byte into `tests/fixtures/hardware-fingerprint/` (see its `PROVENANCE.md`)
  and iterated by `vector_tests.rs`. Never edit them: a change bumps the scheme string `tamga-hw-v1`.
- The crate denies `unsafe_code`; only `windows.rs` and `macos.rs` opt back in, every block with a
  `SAFETY` comment. They only *acquire* bytes; interpreting them (`smbios.rs`, `windows_buffers.rs`,
  `windows_reader.rs`, `macos_reader.rs`, `normalise.rs`, `placeholder.rs`) is safe code compiled in test
  builds on every OS. Parsers take `&[u8]` and judge bytes (ASCII-only rules), never `str::trim` or
  `to_lowercase`.
- No subprocess, no raw value in `Debug`/`Display`/errors, no disk caching; raw buffers are `Zeroizing`.
- Windows and macOS code is only proven by the CI runners of that OS; `cargo check` of a stand-in crate
  against `x86_64-pc-windows-msvc` catches type errors but nothing else.
- `activate_machine` writes `metadata.fingerprint` (also for a plain string, as `{"scheme":"custom"}`) and
  refuses a caller-owned `fingerprint` metadata key. `TamgaError` is not `#[non_exhaustive]`, so that
  refusal is a client-side `TamgaError::Api` (`FINGERPRINT_METADATA_RESERVED`), not a new variant.
- **The server rates the fingerprint; the SDK only reads the rating** (`tamga-api` 0.5.2). A machine carries
  `fingerprint_scheme`, `fingerprint_source`, `fingerprint_strength` and `fingerprint_below_minimum`; a policy
  carries `fingerprint_min_strength`; `GET /machines` takes `filter[fingerprint_strength]` (CSV).
  `models::machine::FingerprintStrength` is the **server's** spelling (`HARDWARE`, `HARDWARE_WEAK`,
  `OS_INSTALL`, `CUSTOM`, `UNREPORTED` plus `Unknown(String)`), not
  `fingerprint::hardware::Strength` (the lower-case label this SDK *claims* in `metadata.fingerprint`;
  the server ignores that claim and rates from the source). All four machine attributes and the policy one
  are `#[serde(default)]`: an older server, and a `.mach` file issued before it, omit them and must keep
  decoding, as `Unreported` / `None` / `false`. There is no ordering on `FingerprintStrength` on purpose;
  `fingerprint_below_minimum` is the server's verdict against the policy's *current* minimum, and it only
  flags, never refuses. The proof and machine-file signatures cover the raw payload bytes, not a
  re-serialised `MachineAttributes`, so adding fields cannot change what verifies.

## Critical Dependency Notes

**`rsa` crate is banned**, enforced by `deny.toml`'s `bans.deny`. RUSTSEC-2023-0071 (Marvin timing
attack on PKCS#1 v1.5 decryption) is unpatched. The only signature is ML-DSA-87, so the ban is a
guard against the crate arriving transitively.

**ML-DSA-87 goes through `aws-lc-sys`, not `aws-lc-rs`.** aws-lc-rs's safe API verifies with an empty
FIPS 204 context only, and every Tamga signature has a context string, so `src/crypto/ml_dsa.rs`
calls `EVP_DigestVerify*` with `EVP_PKEY_CTX_set1_signature_context_string` itself, exactly as the
server signs. It is the only `unsafe` outside the hardware readers (`#![allow(unsafe_code)]` on that
module, a `SAFETY` comment on every block, RAII wrappers for every aws-lc object). Never emulate the
context by prepending bytes to the message: FIPS 204 encodes it, and a home-made encoding is a
different signature. `tests/common/mod.rs` signs through the same FFI (test-only). Keep `aws-lc-sys`
on the version aws-lc-rs links (0.47 with aws-lc-rs 1.19, the pair 0.8.0 shipped), so a consumer that
also uses aws-lc-rs builds one copy of aws-lc, not two (the crate declares a `links` key). Interop
with the server is pinned by the independent vectors, not by matching the server's aws-lc version.

**The context comes from the function called, never from the input.** `verify_license_file*` uses
`tamga/license-file/v1`, `verify_machine_file*` `tamga/machine-file/v1`, `verify_offline_proof_v3`
`tamga/offline-proof/v3`, and response verification `tamga/validation-response/v1`. A certificate's
`BEGIN` label must match the kind of the function (`MalformedPem` otherwise); it never selects a
context. `tests/ml_dsa_vectors.rs` pins that a genuine machine file is refused by the licence-file
verifier, relabelled or not, and the other way round. Run `cargo deny check` before
adding any new dependency — it is not part of `cargo test` or `cargo build`, only CI (and this repo
has no `just check` equivalent yet to bundle it locally).

**Signature covers the base64 string, not decoded bytes** — the single most important gotcha in this
codebase. A `.lic`/`.mach` file's signature is computed over the ASCII/UTF-8 bytes of the `enc`
field's base64-encoded *string itself*, not the bytes you get after decoding it. This is easy to get
backwards when porting verification logic from another language's SDK — always write the negative
test (decoded-bytes verification must fail against a known-good fixture) alongside the positive one.

**Both file formats derive their key with HKDF-SHA256, with different parameters** — and they are
not interchangeable. License file: salt `"tamga:license-file-key-v1"`, info `"license-file"`.
Machine file: salt `"tamga:machine-file-key-v1"`, info = the machine fingerprint, so decrypting one
needs the fingerprint as well as the license key. Do not "unify" them into a single derivation;
that silently breaks interop with whichever format you did not have in mind.

The paragraph above previously described the license-file key as "intentionally not a KDF" — the
raw key bytes zero-padded to 32, via a `src/crypto/naive_key.rs` that no longer exists. That was true before
offline format v2 and is not now; `src/checkout/license_file.rs` calls
`crypto::hkdf::derive_license_file_key`. Corrected 2026-08-20 after `tamga-c`'s native rewrite was
checked against the actual code rather than against this file.

**The two formats also lay out an encrypted `enc` differently** — the same trap one level up. A
`.lic` file's is a single base64 blob of `nonce ‖ ciphertext ‖ tag`. A `.mach` file's is
`"<nonce_b64>.<cipher_b64>"` — two **separately** base64-encoded halves, because the machine path
runs through the server's `FieldEncryption::encrypt`
(`tamga-api/src/shared/crypto/field_encryption.rs:110`) instead of sealing the bytes inline. Slicing
a nonce off the first 12 bytes of a single decode is what this crate did until 2026-08-21, and every
SDK reads it the same wrong way, because the server's own doc comment above `encode_machine_file`
still claims `base64(nonce‖ciphertext‖tag)` and contradicts the code directly beneath it. Trust the
code, not that comment. Branch on the encoding prefix from `alg`, never on whether a dot happens to
be present.

**Whether that misreading actually *fails* depends on how strict the SDK's base64 decoder is, which
is why it went unnoticed for so long.** Both halves are separately padded to a multiple of four (16
and 896 chars on the old captured fixtures), so a decoder that silently skips non-alphabet
characters decodes `nonce_b64 . cipher_b64` as one stream and reconstructs `nonce ‖ ciphertext ‖
tag` byte-for-byte — the wrong parse lands on the right bytes by accident. That is what CPython and
Node do. Rust's `base64` STANDARD engine is strict and refuses at the separator (`Invalid symbol 46,
offset 16`), so here it was an outright failure rather than a latent one. The fix is the same either
way; only the severity differs per language.

**`alg` is one of exactly two strings, matched whole.** `base64+ml-dsa-87` or
`aes-256-gcm+ml-dsa-87`, for `.lic` and `.mach` alike (`machine_file::parse_alg`,
`license_file::validate_alg`). There is no `+v2` marker, no per-licence `scheme` argument and
nothing to cut at a `+`: a `contains()` or prefix test would accept `base64+ml-dsa-87+v2`
or `xbase64+ml-dsa-87junk`. `alg` is **not signed**, so it only picks the plain versus
encrypted layout; the primitive is fixed, which is what removes algorithm confusion. An old `alg`
is `UnsupportedAlgorithm`, never a fallback.

**Verifier hardening that must stay.** `PublicKey::from_spki_der` requires exactly 2614 bytes that
start with the fixed 22-byte prefix `30820a32300b060960864801650304031303820a2100` (OID
`id-ml-dsa-87`, no parameters). `ml_dsa::verify` rejects any signature that is not exactly 4627
bytes before calling aws-lc. Do not add a second key type or a "lenient" parse. Unit tests in
`crypto/ml_dsa.rs` pin each case.

**Machine files carry the same signed `meta` claims as licence files, and `exp` is enforced.**
`check_out_machine.rs:119-133` builds `{"data": <MachineResource>, "meta": <LicenseFileClaims>}`.
`exp` is `ttl.map(..)`, so its absence is legitimate and means the file never expires — do not treat
a missing `exp` as an error. When present it is checked against
`license_file::CLOCK_SKEW_TOLERANCE_SECS`, deliberately the same constant both formats share, and
surfaces as `CheckoutError::Expired`. `verify_machine_file_at` takes a caller-supplied timestamp for
the same reason `verify_license_file_at` does: on an offline path the local clock is the attacker's.

**Offline proofs are `v3.<payload>.<signature>`** (`src/proof_v3.rs`). The signature is over the
ASCII bytes of the base64url payload segment and is verified before anything is decoded, so there
is no byte-exact JSON re-serialisation to get right on the verifier side. The context string is
`tamga/offline-proof/v3` and the payload's `v` must be 3. Any other prefix is
`ProofError::MalformedProof`.

## Testing

- **Coverage gate: 80% lines**, enforced via `cargo llvm-cov nextest --fail-under-lines 80` in CI.
  Run the same command locally before opening a PR — `cargo test` alone does not check coverage.
- Unit tests live inline (`#[cfg(test)]`) next to the code they cover. Integration tests live in
  `tests/*.rs`, one file per feature area (`tests/license_validation.rs`,
  `tests/checkout_license_file.rs`, etc.) and mock the HTTP layer with `wiremock` — no live server
  required.
- `tests/fixtures/ml-dsa/` holds the Tamga API's own ML-DSA-87 conformance vectors (see its
  `PROVENANCE.md`), generated by Python `cryptography`, an implementation independent of aws-lc.
  `tests/fixtures/machine-file-ml-dsa/` holds machine files written by the server's real encoder
  (its README has the command). They must come from the server, not be generated by this crate: a
  fixture that matches this SDK's own assumptions cannot catch an interop bug, which is how three
  verification defects survived two years of green CI in all eight SDKs at once. ML-DSA signing is
  randomised, so they are **verify-only**: never assert that a signature this crate produces equals
  a committed one. `tests/ml_dsa_vectors.rs` runs the licence/machine vectors, every `wrong_context`
  certificate, the cross-kind cases and the other negative cases; `tests/machine_file_fixtures.rs`
  runs the server's machine files end to end; `tests/proof_v3.rs` and `tests/response_signing.rs`
  run every proof and reply case. The licence and machine vectors carry every attribute the server
  serializes, so they must pass the whole verify path (pass the plain licence's key and the machine's
  fingerprint: a plain file is compared with what the caller holds).
- **`src/crypto/`, `src/checkout/` and `src/proof_v3.rs` require a `security-reviewer` pass before
  merge.** Do not batch multiple crypto areas into one PR; each covers materially different
  primitives.

## Branch & Commit Convention

Branches: `feat/*`, `fix/*`, `chore/*`, `refactor/*`, `docs/*`
Commits: [Conventional Commits](https://www.conventionalcommits.org/) (`feat: …`, `fix: …`, etc.) —
release-plz reads this history directly to compute the next version and generate `CHANGELOG.md`;
an inaccurate commit type can skip a release entirely.

## Release: release-plz can under-compute the bump on this crate

On 2026-08-21 the release PR for the 0.3.0 content came out as **0.2.7** — a patch. The
change was breaking: `ResponseInfo` gained `#[non_exhaustive]`, `TamgaError::RateLimited`
gained a `response_info` field, and `CheckoutError` gained an `UnknownSigningKey` variant.

`cargo semver-checks check-release`, run locally against the same `main` commit, reports
**"semver requires new major version: 3 major and 0 minor checks failed"** — which on a 0.x
crate is the minor slot, i.e. 0.3.0. release-plz in CI reported "✓ API compatible changes"
on that same commit and computed a patch. Both runs used a cargo-semver-checks that carries
all three lints, so the tool version is not the difference; what release-plz feeds it is.

Shipping the patch would have been the real harm: `^0.2` resolves 0.2.7 but not 0.3.0, so
every pinned consumer would have auto-upgraded into three breaking changes.

**Until the cause is found, verify the bump before merging a release PR.** Run
`cargo semver-checks check-release` against `main` and compare its verdict with the version
the release PR proposes. When they disagree, a commit carrying a `BREAKING CHANGE:` trailer
forces the correct slot — verified on a throwaway clone to produce 0.3.0, not 1.0.0.
