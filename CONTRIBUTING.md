# Contributing to tamga-rust

## Dev Setup

```bash
git clone https://github.com/tamga-sh/tamga-rust
cd tamga-rust
cargo build
```

No external services are required to build or run the unit test suite — this
is a client SDK, not a server. Integration tests that exercise the HTTP layer
run against a mocked server (`wiremock`), not a live Tamga deployment.

## Commands

```bash
cargo fmt                                            # format
cargo fmt --check                                    # format check (CI)
cargo clippy --all-targets --all-features -- -D warnings   # lint (CI uses --all-targets; plain `cargo clippy` misses test-only lints)
cargo test                                           # run tests
cargo llvm-cov nextest --lcov --fail-under-lines 80  # coverage gate (CI)
cargo deny check                                     # license/advisory/ban policy
cargo doc --no-deps --open                           # build + view docs locally
```

## MSRV Policy

Minimum Supported Rust Version is **1.89**, pinned in these places that must
stay in sync:

- `Cargo.toml` → `rust-version = "1.89"`
- `clippy.toml` → `msrv = "1.89"`
- `.github/workflows/ci.yml` → the `msrv` and `msrv-platforms` jobs using `1.89.0`

1.89 was measured, not assumed (0.7.0, raised from 1.85): in a scratch consumer
crate (edition 2021, default resolver) `cargo +1.89 generate-lockfile && cargo
+1.89 check` succeeds, and `cargo +1.88 check` on the same lockfile fails
because `aes 0.9.4` and `uuid 1.29.3` need 1.89 (`sha2 0.11.3` needs 1.88). A
dependency's own requirement can rise with a later release, which is why the MSRV
jobs do not trust the committed `Cargo.lock` (it tracks the latest dependencies):
they regenerate the lockfile with
`CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback` and check with an explicit
`cargo +1.89.0`. An explicit `+toolchain` is required:
`rust-toolchain.toml` (`channel = "stable"`) takes precedence over the default
toolchain the setup action installs, which is how the old job (pinned `1.75.0`)
kept passing while actually running on stable.

Bumping the MSRV requires updating all three in the same PR, plus a note in
`CHANGELOG.md` (MSRV bumps are a breaking change per SemVer convention for
libraries).

## Branch & Commit Convention

Branches: `feat/*`, `fix/*`, `chore/*`, `refactor/*`, `docs/*`

Commits: [Conventional Commits](https://www.conventionalcommits.org/)
(`feat: …`, `fix: …`, `docs: …`, `refactor: …`, `test: …`, `chore: …`,
`perf: …`, `ci: …`). release-plz reads this history directly to compute the
next version and generate `CHANGELOG.md` — inaccurate commit types produce an
inaccurate changelog and can skip a release entirely.

## Required Status Checks (Branch Protection)

Configure these `.github/workflows/ci.yml` jobs as required checks before
merging to `main` (job names must match the workflow exactly):

- `fmt`
- `clippy`
- `deny`
- `test-and-coverage`
- `msrv`

## Security-Sensitive Changes

Any change under `src/crypto/` or `src/checkout/` (signature verification,
key derivation, decryption) requires a `security-reviewer` pass
(`ecc:security-review`) before merge. Do not merge crypto-path changes on
`rust-reviewer` approval alone.
