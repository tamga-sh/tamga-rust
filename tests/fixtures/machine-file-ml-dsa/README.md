# Server-minted ML-DSA-87 machine files

Every `.machine` file here came out of the Tamga API's own encoder: they were
written by `cargo run --example gen_machine_file_fixtures -- <dir>` in
`tamga-api` (branch `feat/p384-signing-migration`, commit `ac015d9`), which
builds the payload exactly as `check_out_machine` does and hands it to the real
`encode_machine_file`. The generator's self-check decoded, decrypted and
verified every file before it exited.

`manifest.json` records what each file is (alg, ids, licence key, fingerprint,
the account key and its `kid`, whether it is expired). The account key is a
throwaway generated for this run and signs nothing real.

ML-DSA signing is randomised, so these are **verify-only** fixtures: do not
edit them by hand and never compare a fresh signature with one of them.
Regenerate them with the command above.

Used by `tests/machine_file_fixtures.rs`.
