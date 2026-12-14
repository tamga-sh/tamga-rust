//! The offline vectors are copies: this fails when one is edited or replaced
//! without `PROVENANCE.md` being updated to the commit it was copied from.

use sha2::{Digest, Sha256};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/offline");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn every_offline_vector_matches_the_hash_recorded_in_provenance() {
    let provenance = std::fs::read_to_string(format!("{DIR}/PROVENANCE.md")).unwrap();
    let mut checked = 0;
    for row in provenance.lines().filter(|l| l.starts_with("| `")) {
        let cells: Vec<&str> = row.split('|').map(str::trim).collect();
        let (file, hash) = (cells[1].trim_matches('`'), cells[3]);
        if hash.len() != 64 {
            continue;
        }
        let bytes =
            std::fs::read(format!("{DIR}/{file}")).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(hex(&Sha256::digest(&bytes)), hash, "{file}");
        checked += 1;
    }
    assert_eq!(checked, 9, "every vector has a row");
}

#[test]
fn no_offline_vector_is_missing_from_provenance() {
    let provenance = std::fs::read_to_string(format!("{DIR}/PROVENANCE.md")).unwrap();
    for dir in [DIR.to_owned(), format!("{DIR}/server-minted")] {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if !path.is_file() || path.extension().is_some_and(|e| e == "md") {
                continue;
            }
            let rel = path
                .strip_prefix(DIR)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            assert!(provenance.contains(&format!("`{rel}`")), "{rel}");
        }
    }
}
