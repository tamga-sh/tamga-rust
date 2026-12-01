//! Every GitHub Actions workflow limits the `GITHUB_TOKEN` (CodeQL rule
//! `actions/missing-workflow-permissions`): either a top-level `permissions:`
//! block, or one on every job.

fn workflows() -> Vec<(&'static str, String)> {
    vec![
        (
            "ci.yml",
            include_str!("../.github/workflows/ci.yml").replace("\r\n", "\n"),
        ),
        (
            "release.yml",
            include_str!("../.github/workflows/release.yml").replace("\r\n", "\n"),
        ),
    ]
}

/// Job names: two-space-indented keys directly under `jobs:`.
fn job_blocks(text: &str) -> Vec<(String, String)> {
    let after_jobs = text.split("\njobs:\n").nth(1).expect("a jobs: section");
    let mut blocks: Vec<(String, String)> = Vec::new();
    for line in after_jobs.lines() {
        let is_job_header = line.starts_with("  ")
            && !line.starts_with("   ")
            && line.trim_end().ends_with(':')
            && !line.trim_start().starts_with('#');
        if is_job_header {
            blocks.push((line.trim().trim_end_matches(':').to_string(), String::new()));
        } else if let Some((_, body)) = blocks.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    blocks
}

#[test]
fn every_workflow_limits_the_github_token() {
    for (name, text) in workflows() {
        let top_level = text.lines().any(|l| l.starts_with("permissions:"));
        if top_level {
            continue;
        }
        for (job, body) in job_blocks(&text) {
            assert!(
                body.lines().any(|l| l.starts_with("    permissions:")),
                "{name}: job `{job}` has no `permissions:` and the workflow sets none at the top"
            );
        }
    }
}

#[test]
fn the_ci_workflow_asks_for_read_access_only() {
    let ci = &workflows()[0].1;
    let block: Vec<&str> = ci
        .lines()
        .skip_while(|l| !l.starts_with("permissions:"))
        .take(3)
        .collect();
    assert_eq!(
        block.first(),
        Some(&"permissions:"),
        "ci.yml needs a top-level block"
    );
    assert_eq!(block.get(1).map(|l| l.trim()), Some("contents: read"));
}
