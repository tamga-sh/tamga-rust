//! Offline (air-gapped) activation, end to end.
//!
//! First run: prints the request URL (and writes the `.req` file). Carry it to
//! any connected device, open the page, type the licence key and download the
//! `.tamga` bundle. Second run with the bundle path: imports it. Every run ends
//! with the start-up check an application does.
//!
//! ```bash
//! TAMGA_ACCOUNT_ID=... TAMGA_PRODUCT_ID=... TAMGA_LICENSE_KEY=... \
//!     TAMGA_ML_DSA_PUBKEY_B64=... TAMGA_PAGE_URL=https://console.example.com \
//!     cargo run --example offline_activation                       # request
//! ... cargo run --example offline_activation -- ./licence.tamga    # import
//! ```
//!
//! The state is kept in `./tamga-offline-state` so the example is
//! self-contained; a real application uses the platform default directory (omit
//! `state_backend`) or a keychain-backed `StateBackend`. A terminal QR code is
//! left out on purpose: the library hands back the URL string, render it with
//! the QR crate of your choice.

use std::sync::Arc;

use tamga::checkout::key_set::SigningKeySet;
use tamga::offline::{
    FileStateBackend, MachineInfo, OfflineActivator, OfflineConfig, OfflineError, RequestKind,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let account_id: uuid::Uuid = std::env::var("TAMGA_ACCOUNT_ID")?.parse()?;
    let product_id: uuid::Uuid = std::env::var("TAMGA_PRODUCT_ID")?.parse()?;
    let license_key = std::env::var("TAMGA_LICENSE_KEY")?;
    // The account's ML-DSA-87 public key, compiled into the application.
    let keys = SigningKeySet::from_public_keys([std::env::var("TAMGA_ML_DSA_PUBKEY_B64")?])?;
    let fingerprint =
        std::env::var("TAMGA_FINGERPRINT").unwrap_or_else(|_| "example-device".into());

    let mut config = OfflineConfig::new(account_id, product_id, license_key, fingerprint, keys)
        .state_backend(Arc::new(FileStateBackend::in_dir("tamga-offline-state")));
    if let Ok(page) = std::env::var("TAMGA_PAGE_URL") {
        config = config.page_base_url(page);
    }
    let activator = OfflineActivator::new(config)?;

    match std::env::args().nth(1) {
        Some(path) => {
            let verified = activator.import_bundle(&std::fs::read_to_string(path)?)?;
            println!("installed bundle {}", verified.bundle.jti);
        }
        None => match activator.verify_installed() {
            Ok(_) => println!("already activated"),
            Err(OfflineError::StateMissing) => {
                let request = activator.create_request(
                    RequestKind::Activate,
                    MachineInfo {
                        hostname: std::env::var("HOSTNAME").ok(),
                        platform: Some(std::env::consts::OS.into()),
                        ..Default::default()
                    },
                )?;
                std::fs::write(&request.file_name, &request.file_bytes)?;
                println!("request file: {}", request.file_name);
                match &request.url {
                    Some(url) => println!("open (or show as a QR code):\n{url}"),
                    None => println!("paste this on the activation page:\n{}", request.text),
                }
                return Ok(());
            }
            Err(other) => return Err(other.into()),
        },
    }

    // What every start of the application does.
    let verified = activator.verify_installed()?;
    println!(
        "licence {} verified at trusted time {}",
        verified.license.license.id, verified.trusted_now
    );
    Ok(())
}
