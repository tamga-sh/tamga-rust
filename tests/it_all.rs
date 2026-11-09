//! Every integration test of the crate, compiled into one test binary instead of one per file.
//!
//! Each `tests/*.rs` file used to be its own crate that linked `tamga`, reqwest, tokio, wiremock
//! and aws-lc-rs again, and an edit of `src/` relinked all of them. The files did not move: each
//! is now a module of this binary (`docs/dev/build-performance.md`). `Cargo.toml` sets
//! `autotests = false`, so a new `tests/*.rs` file must be added below as `mod <file>;`, or the
//! `test_layout` guard fails. Run one file with
//! `cargo nextest run --test it_all -E 'test(/^<file>::/)'` or `cargo test --test it_all <file>::`.

mod artifacts;
mod checkout_license_file;
mod checkout_machine_file;
mod components_processes;
mod entitlements;
mod error_model;
mod fingerprint_vectors;
mod license_check_in;
mod license_validation;
mod machine_file_v2_fixtures;
mod machine_management;
mod machine_offline_proof;
mod machine_reads;
mod policy_reads;
mod process_lifecycle;
mod rate_limit;
mod signing_keys;
mod test_layout;
mod transport;
mod upgrade_and_health;
