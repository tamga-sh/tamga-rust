//! Test layout guard: every `tests/*.rs` file is compiled by exactly one test target.
//!
//! `Cargo.toml` sets `autotests = false` and compiles the integration tests into one binary
//! (`tests/it_all.rs` declares each file as `mod <file>;`), so a new test file that nobody names
//! would silently never compile or run. This fails until the file is a `[[test]]` path in
//! `Cargo.toml` or a `mod` of exactly one target root.

use std::{collections::BTreeMap, fs, path::Path};

/// The `path = "tests/..."` values of the `[[test]]` entries of a manifest.
fn declared_targets(manifest: &str) -> Vec<String> {
    manifest
        .lines()
        .filter_map(|line| line.trim().strip_prefix("path = \"tests/"))
        .filter_map(|rest| rest.strip_suffix('"'))
        .map(str::to_owned)
        .collect()
}

/// The `mod <name>;` declarations at the start of a line of a target's source.
fn declared_modules(source: &str) -> Vec<String> {
    source
        .lines()
        .filter_map(|line| line.strip_prefix("mod "))
        .filter_map(|rest| rest.strip_suffix(';'))
        .map(str::to_owned)
        .collect()
}

/// Every problem of the layout: unwired files, files compiled twice, targets that do not exist.
///
/// `files` are the stems of the `tests/*.rs` files; `read_target` returns the source of a
/// `[[test]]` path relative to `tests/`, or `None` when it does not exist.
fn layout_problems(
    manifest: &str,
    files: &[String],
    read_target: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut problems = Vec::new();
    if !manifest
        .lines()
        .any(|line| line.trim() == "autotests = false")
    {
        problems.push("Cargo.toml must set `autotests = false`".to_owned());
    }
    let mut compiled_by: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for target in declared_targets(manifest) {
        let Some(source) = read_target(&target) else {
            problems.push(format!("[[test]] path tests/{target} does not exist"));
            continue;
        };
        if let Some(file) = target.strip_suffix(".rs").filter(|f| !f.contains('/')) {
            compiled_by
                .entry(file.to_owned())
                .or_default()
                .push(format!("[[test]] {target}"));
        }
        for module in declared_modules(&source) {
            if files.contains(&module) {
                compiled_by
                    .entry(module)
                    .or_default()
                    .push(format!("mod in tests/{target}"));
            }
        }
    }
    for file in files {
        match compiled_by.get(file).map(Vec::as_slice) {
            None | Some([]) => problems.push(format!(
                "tests/{file}.rs is compiled by no target: add `mod {file};` to tests/it_all.rs"
            )),
            Some([_]) => {}
            Some(many) => problems.push(format!("tests/{file}.rs is compiled twice: {many:?}")),
        }
    }
    problems
}

#[test]
fn every_test_file_is_compiled_by_a_declared_target() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tests = crate_dir.join("tests");
    let manifest = fs::read_to_string(crate_dir.join("Cargo.toml")).unwrap();
    let mut files: Vec<String> = fs::read_dir(&tests)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter_map(|name| name.strip_suffix(".rs").map(str::to_owned))
        .collect();
    files.sort();
    let problems = layout_problems(&manifest, &files, |target| {
        fs::read_to_string(tests.join(target)).ok()
    });
    assert!(
        problems.is_empty(),
        "test layout problems:\n{}",
        problems.join("\n")
    );
}

#[test]
fn an_unwired_or_doubly_wired_file_is_reported() {
    let sources: BTreeMap<&str, &str> = [
        ("it_a.rs", "mod one;\nmod two;\n"),
        ("it_b.rs", "mod two;\n"),
        ("alone.rs", ""),
    ]
    .into_iter()
    .collect();
    let read = |target: &str| sources.get(target).map(|s| (*s).to_owned());
    let files: Vec<String> = ["alone", "it_a", "it_b", "one", "three", "two"]
        .iter()
        .map(|f| (*f).to_owned())
        .collect();
    let manifest = "autotests = false\n\
        [[test]]\npath = \"tests/it_a.rs\"\n\
        [[test]]\npath = \"tests/it_b.rs\"\n\
        [[test]]\npath = \"tests/alone.rs\"\n\
        [[test]]\npath = \"tests/gone.rs\"\n";

    let text = layout_problems(manifest, &files, read).join("\n");

    assert!(
        text.contains("tests/three.rs is compiled by no target"),
        "{text}"
    );
    assert!(text.contains("tests/two.rs is compiled twice"), "{text}");
    assert!(text.contains("tests/gone.rs does not exist"), "{text}");
    assert!(!text.contains("tests/one.rs"), "{text}");
    assert!(!text.contains("tests/alone.rs"), "{text}");
    assert!(!text.contains("tests/it_a.rs is"), "{text}");
    assert!(
        layout_problems("[[test]]\npath = \"tests/it_a.rs\"\n", &files, read)
            .iter()
            .any(|p| p.contains("autotests")),
    );
}
