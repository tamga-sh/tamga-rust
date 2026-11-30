//! Contract B8: the trust-anchor rule is in the README and on the methods that
//! fetch signing keys, and the advice it forbids is gone.

// A Windows checkout turns `\n` into `\r\n`; the phrases below span lines.
fn normalised(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn readme() -> String {
    normalised(include_str!("../README.md"))
}

fn client() -> String {
    normalised(include_str!("../src/client.rs"))
}

fn key_set() -> String {
    normalised(include_str!("../src/checkout/key_set.rs"))
}

fn lib() -> String {
    normalised(include_str!("../src/lib.rs"))
}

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
    let readme = readme();
    assert!(readme.contains("Secure integration checklist"));
    assert!(readme.contains("**Trust anchor rule.**"));
    for phrase in [
        "only trustworthy in a",
        "backend the vendor controls",
        "keys compiled into its build",
        "must never\nmerge fetched keys into that set",
        "*before*\nrotating",
        "keeping retired keys in the set",
    ] {
        assert!(readme.contains(phrase), "README lacks: {phrase}");
    }
}

#[test]
fn both_fetch_methods_carry_the_rule() {
    for item in [
        "pub async fn list_signing_keys(",
        "pub async fn signing_key_set(",
    ] {
        let client = client();
        let docs = doc_of(&client, item);
        assert!(docs.contains("**Trust anchor.**"), "{item} lacks the rule");
        assert!(docs.contains("backend the vendor controls"), "{item}");
        assert!(docs.contains("keys compiled into its build"), "{item}");
        assert!(docs.contains("never merge fetched keys"), "{item}");
    }
}

#[test]
fn the_key_set_and_crate_docs_carry_it_too() {
    assert!(key_set().contains("# Trust anchor"));
    assert!(lib().contains("**Trust anchor.**"));
}

#[test]
fn the_advice_the_rule_forbids_is_gone() {
    let (readme, lib, key_set) = (readme(), lib(), key_set());
    for (name, text) in [
        ("README", &readme),
        ("lib.rs", &lib),
        ("key_set.rs", &key_set),
    ] {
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
    assert!(!readme.contains("fetch the set with a\n  back-office token"));
}
