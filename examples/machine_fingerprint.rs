//! Prints this machine's hardware fingerprint as `<fingerprint hex> <source label>`.
//!
//! ```text
//! cargo run --example machine_fingerprint -- <account-uuid> [--allow-os-install-ids] [--source <label>]...
//! ```
//!
//! `<account-uuid>` is the Tamga account UUID (lowercase, hyphenated); when it
//! is omitted the `TAMGA_ACCOUNT_ID` environment variable is used. `--source`
//! pins a source (see `Source::label`) and may be repeated.
//!
//! The only thing written to stdout is that one line, so the output of the
//! SDKs can be diffed. When no source is usable the exit status is non-zero
//! and stderr lists every source tried with its reason. No raw hardware value
//! is ever printed.

use std::process::ExitCode;

use tamga::fingerprint::hardware::{DetectError, Detector, Source};

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<String, String> {
    let mut namespace = None;
    let mut allow_os_install_ids = false;
    let mut pinned: Vec<Source> = Vec::new();

    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--allow-os-install-ids" => allow_os_install_ids = true,
            "--source" => {
                let label = args.next().ok_or("--source needs a label")?;
                let source = Source::from_label(&label)
                    .ok_or_else(|| format!("unknown source label {label:?}"))?;
                pinned.push(source);
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            _ if namespace.is_none() => namespace = Some(arg),
            _ => return Err("more than one account UUID given".to_owned()),
        }
    }

    let namespace = namespace
        .or_else(|| std::env::var("TAMGA_ACCOUNT_ID").ok())
        .ok_or("pass the account UUID as an argument or set TAMGA_ACCOUNT_ID")?;

    let mut detector = Detector::new(&namespace)
        .map_err(|err| err.to_string())?
        .allow_os_install_ids(allow_os_install_ids);
    if !pinned.is_empty() {
        detector = detector.sources(pinned);
    }

    let fingerprint = detector.detect().map_err(|err| match err {
        DetectError::NoUsableSource { tried } => {
            let mut text = String::from("no usable hardware fingerprint source:");
            for (source, reason) in tried {
                text.push_str(&format!("\n  {source}: {reason}"));
            }
            text
        }
        other => other.to_string(),
    })?;
    Ok(format!("{} {}", fingerprint.value(), fingerprint.source()))
}
