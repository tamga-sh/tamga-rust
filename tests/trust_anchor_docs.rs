//! Contract B8: the trust-anchor rule is in the README and on the methods that
//! fetch signing keys, and the advice it forbids is gone.

const README: &str = include_str!("../README.md");
const CLIENT: &str = include_str!("../src/client.rs");
const KEY_SET: &str = include_str!("../src/checkout/key_set.rs");
const LIB: &str = include_str!("../src/lib.rs");

fn doc_of<'a>(source: &'a str, item: &str) -> &'a str {
    let end = source
        .find(item)
        .unwrap_or_else(|| panic!("{item} not found"));
    let start = source[..end]
        .rmatch_indices("\n\n")
        .next()
        .map(|(i, _)| i)
        .unwrap_or(0);
    let block_start = source[..end]
        .rfind("    /// `GET /signing-keys`")
        .unwrap_or(start);
    &source[block_start..end]
}

#[test]
fn the_readme_states_the_rule() {
    assert!(README.contains("Secure integration checklist"));
    assert!(README.contains("**Trust anchor rule.**"));
    for phrase in [
        "only trustworthy in a",
        "backend the vendor controls",
        "keys compiled into its build",
        "must never\nmerge fetched keys into that set",
        "*before*\nrotating",
        "keeping retired keys in the set",
    ] {
        assert!(README.contains(phrase), "README lacks: {phrase}");
    }
}

#[test]
fn both_fetch_methods_carry_the_rule() {
    for item in [
        "pub async fn list_signing_keys(",
        "pub async fn signing_key_set(",
    ] {
        let docs = doc_of(CLIENT, item);
        assert!(docs.contains("**Trust anchor.**"), "{item} lacks the rule");
        assert!(docs.contains("backend the vendor controls"), "{item}");
        assert!(docs.contains("keys compiled into its build"), "{item}");
        assert!(docs.contains("never merge fetched keys"), "{item}");
    }
}

#[test]
fn the_key_set_and_crate_docs_carry_it_too() {
    assert!(KEY_SET.contains("# Trust anchor"));
    assert!(LIB.contains("**Trust anchor.**"));
}

#[test]
fn the_advice_the_rule_forbids_is_gone() {
    for (name, text) in [("README", README), ("lib.rs", LIB), ("key_set.rs", KEY_SET)] {
        for banned in [
            "Re-fetch, or ship",
            "refresh your keys",
            "(refresh the keys)",
            "or with no network at\n// all",
        ] {
            assert!(!text.contains(banned), "{name} still says: {banned}");
        }
    }
    // The old equivalence between the two sources is not offered to client apps.
    assert!(!README.contains("fetch the set with a\n  back-office token"));
}
