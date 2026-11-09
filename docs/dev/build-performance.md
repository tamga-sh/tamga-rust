# Build and test performance (local)

What was changed to make local `cargo` builds and test runs of this crate faster, why, and what
to check before merging. Scope: the developer machine. CI (`.github/workflows/`) is not changed
by this work; the follow-ups it needs are at the end.

**Not measured on tamga-rust yet.** The settings were measured on alaz-app (a 1000-crate Rust
workspace on an Intel MacBook Pro, macOS 26), whose `docs/dev/build-performance.md` holds the
method and every number; the figures below are quoted from there. This crate is much smaller
(about 170 crates in its normal dependency graph, 226 with dev-dependencies, 19 integration test
files), so the absolute gains will be smaller. The ratios are expected to hold because the same
two costs dominate: recompiling the edited crate, and linking one test binary per test file.

## What changed

### Dev profile (`Cargo.toml`)

```toml
[profile.dev]
incremental = true          # was false (commit eeb32df)
split-debuginfo = "off"     # kept

[profile.dev.package."*"]   # new: third-party crates without debug info
debug = false
```

- **Incremental back on.** eeb32df turned it off together with `split-debuginfo = "off"` because
  the pair of incremental caches and macOS's default `split-debuginfo = "unpacked"` (one loose
  `.o` per codegen unit next to every test binary) grew `target/` to hundreds of GB. The loose
  files came from `"unpacked"`; with `"off"` kept, incremental costs little disk. Incremental
  only applies to this crate (dependencies are never built incrementally), which is exactly the
  code that changes on every edit.
- **`split-debuginfo = "off"` kept.** alaz-app measured `"unpacked"` and rejected it: a rebuild
  after an edit +6 %, a rebuild with nothing changed +77 %, and `target/` grew from 69 to 200 GiB
  with 319 000 loose `.o` files.
- **No debug info for third-party crates.** Smaller test binaries and less work for the linker.
  The crate's own code keeps its debug level, so backtraces and a debugger still show its lines.
- alaz-app, same three settings (plus `debug = "line-tables-only"` for its own crates): one
  comment added to the main library crate, rebuild of the tests, **517 s to 288 s (-44 %)**; one
  edited test file 7.2 s to 5.5 s (-24 %); test executables -7 % in size; `target/` +5 % for the
  incremental caches; the first cold build +12 %, paid once, for writing those caches.

No conflict elsewhere in the repository: there is no `.cargo/config.toml`, and
`rust-toolchain.toml` only selects `stable` with rustfmt and clippy. A user-level
`~/.cargo/config.toml` takes precedence over the `[profile.dev]` keys of the manifest (the owner's
machine sets `debug = "line-tables-only"` there, so the crate's own code gets line tables there);
the `package."*"` override still applies to dependencies.

**CI is not affected.** `.github/workflows/ci.yml` does not set `CARGO_INCREMENTAL` itself, but
every job uses `Swatinem/rust-cache@v2`, which exports `CARGO_INCREMENTAL=0`; the environment
variable overrides the profile, so CI keeps non-incremental builds. `debug = false` for
dependencies does change CI builds slightly (smaller binaries; coverage is unaffected because
the coverage mapping does not use debug info and only this crate is reported). The MSRV job (1.75) accepts all three keys.

### One integration test binary

Every `tests/*.rs` file used to be its own crate: 19 test binaries, each linking `tamga`,
reqwest, rustls, tokio, wiremock and aws-lc-rs again, and an edit of `src/` relinked all 19.

- `Cargo.toml` sets `autotests = false` and declares a single `[[test]]` target, `it_all`.
- `tests/it_all.rs` declares each test file as `mod <file>;`. The files did not move or change,
  so links to `tests/<file>.rs` in docs and comments stay valid. None needed editing: there are
  no shared support modules (`mod common;`), no `crate::` paths, no inner attributes
  (`#![cfg(feature = ...)]`), no insta snapshots in `tests/`, no proptest regression files, and
  both fixture readers use `env!("CARGO_MANIFEST_DIR")`.
- `tests/test_layout.rs` (also in `it_all`) fails when a `tests/*.rs` file is compiled by no
  target or by two, or a `[[test]]` path does not exist. Without it a new test file nobody adds
  to `it_all.rs` would silently never compile or run.
- **Nothing stays standalone**, because nothing qualifies: no CI step, script or doc names a test
  binary (`grep -rnE "binary\(|--test " .github docs`: no match), no test needs a crate feature
  (`blocking`, `native-tls`) the others do not, none re-executes `current_exe`, none uses
  `harness = false`, and the two examples stay examples (`autotests` does not touch them). For an
  SDK crate a future feature-gated test file gets its own `[[test]]` entry with the
  `required-features` it needs, rather than a `#![cfg(feature = ...)]` inside `it_all`.
- Wiring was checked without compiling: `cargo metadata --no-deps` lists one test target, and a
  script counting `[[test]]` paths plus `mod` lines found each of the 21 `tests/*.rs` files
  compiled exactly once.
- alaz-app, grouping ~200 test files of its main crate into 24 binaries: cold test build
  **-31 %**, rebuild of the tests after a library edit **-76 %** (288 s to 69 s), test
  executables -79 % in bytes, `target/` -61 %. The cost: editing one test file recompiles its
  whole group, +23 % there (5.5 s to 6.8 s). This crate has 6 500 lines of tests in total, so one
  group is the simple choice; split it in two (for example offline verification vs. HTTP client)
  only if editing a test file becomes noticeably slow.

## Running tests now

```sh
cargo nextest run                                          # everything (same as before)
cargo nextest run --test it_all -E 'test(/^rate_limit::/)' # one file
cargo test --test it_all rate_limit::                      # one file, without nextest
cargo test --test it_all rate_limit::some_test_name        # one test
```

`cargo test --test rate_limit` no longer exists; the module path is the old file name. Under
plain `cargo test` the tests of all files now run as threads of one process rather than in 19
processes (nextest still runs each test in its own process).

## Machine-level note: one toolchain

Use rustup's `cargo` and `rustc`, not Homebrew's. Homebrew installs both into `/usr/local/bin`,
which usually comes before `~/.cargo/bin` on `PATH` (it does on the owner's machine today:
`which -a rustc` lists `/usr/local/bin/rustc` first), so `rust-toolchain.toml` is ignored. Two
measured consequences in alaz-app: the same compiler version built 9 % slower from Homebrew,
and mixing the two (one tool on rustup, another on Homebrew) gives every crate a different
metadata hash, so `target/` holds two copies of everything and each switch rebuilds the whole
graph. Fix it machine-wide, never per tool: `brew uninstall rust`, or put `~/.cargo/bin` first in
the login shell's `PATH` and restart terminals and editors.

## Verify before merging

Nothing here was compiled or run when it was written. Before merging:

1. **Same tests, none lost.** On `main` and on this branch, compare
   `cargo nextest list` (or `cargo test -- --list 2>/dev/null | grep -c ': test$'`). Expected:
   174 integration tests before (by `#[test]`/`#[tokio::test]` count), 176 after (the two layout
   guard tests), every old `<file>::<test>` present as `<file>::<test>` under `it_all`; unit and
   doc tests unchanged.
2. **Lints**, exactly as CI: `cargo clippy --all-targets --all-features -- -D warnings`, and
   `cargo fmt --check`. Watch for lints that only appear now that files share a crate (none is
   expected: no `pub` items in tests, no inner attributes).
3. **Every feature combination CI builds**: default features (the test job), `--all-features`
   (clippy, MSRV `cargo check` on 1.75.0), and as a spot check `--no-default-features
   --features native-tls` and `--features blocking`.
4. **Full test run and coverage**: `cargo llvm-cov nextest --lcov --fail-under-lines 80` (what CI
   runs), plus one plain `cargo test` run, since that now runs all integration tests in one
   process; watch `rate_limit` and other timing-sensitive tests for flakiness under that load.
5. **Guard is live**: add an empty `tests/probe.rs`, run
   `cargo nextest run --test it_all -E 'test(/^test_layout::/)'`, expect a failure naming it,
   delete the probe.
6. **Timing**, on `main` and on this branch, each after `cargo clean`: the cold
   `cargo test --no-run`, a no-op rebuild, a rebuild after appending a comment to `src/lib.rs`,
   a rebuild after appending a comment to one test file, the number of executables in
   `target/debug/deps`, and the size of `target/`. Record them here, replacing the alaz-app
   figures as the evidence.

## Follow-ups (not done here)

- **CI:** set `CARGO_INCREMENTAL: "0"` explicitly in the workflow `env:` so non-incremental CI
  builds no longer depend on a side effect of `Swatinem/rust-cache`. Not changed here because
  this work does not touch `.github/`.
- **Two crypto backends:** `reqwest`'s `rustls-tls` feature builds rustls on `ring`, while the
  crate itself uses `aws-lc-rs`, so every consumer compiles both C-backed crypto libraries.
  Selecting one provider is an API/feature decision and needs its own release; alaz-app lists it
  as a cost it pays through this crate.
- **Release:** release-plz compares the package contents with the published crate, and
  `Cargo.toml` and `tests/` are part of the package, so these commits will likely appear in the
  next release PR (as Miscellaneous and Testing entries) even though no public API changed.
