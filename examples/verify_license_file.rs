//! Checks out an encrypted `.lic` file and verifies it fully offline (no
//! further network access past the initial checkout call).
//!
//! ```bash
//! TAMGA_ACCOUNT_ID=... TAMGA_HOST=api.tamga.sh TAMGA_LICENSE_ID=... \
//!     TAMGA_LICENSE_KEY=... TAMGA_PRODUCT_ID=... TAMGA_ML_DSA_PUBKEY_B64=... \
//!     cargo run --example verify_license_file
//! ```
//!
//! `TAMGA_ML_DSA_PUBKEY_B64` stands in for the account's ML-DSA-87 public key
//! (SPKI DER, base64) that you compile into your application. Do not fetch it at runtime: a key set from the network is
//! only trustworthy in a backend you control (see
//! `tamga::checkout::key_set::SigningKeySet`).

use tamga::checkout::key_set::SigningKeySet;
use tamga::checkout::license_file::verify_license_file_with_key_set_options;
use tamga::checkout::options::LicenseVerifyOptions;
use tamga::error::CheckoutError;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let account_id = std::env::var("TAMGA_ACCOUNT_ID")?;
    let host = std::env::var("TAMGA_HOST").unwrap_or_else(|_| "api.tamga.sh".to_string());
    let license_id: uuid::Uuid = std::env::var("TAMGA_LICENSE_ID")?.parse()?;
    let license_key = std::env::var("TAMGA_LICENSE_KEY")?;
    let product_id: uuid::Uuid = std::env::var("TAMGA_PRODUCT_ID")?.parse()?;
    let keys = SigningKeySet::from_public_keys([std::env::var("TAMGA_ML_DSA_PUBKEY_B64")?])?;

    let config = ClientConfig::builder(account_id, host)
        .auth(AuthTransport::License(license_key.clone()))
        .build();
    let client = Client::new(config)?;

    // A 1-hour file. `encrypt` is `None`, which means encrypted under
    // licence-key auth: the server refuses a plain file to this credential.
    let pem = client
        .check_out_license(license_id, None, Some(3600))
        .await?;

    // --- Everything below this point requires no network access at all. ---

    // One account's signing key signs every product's licences, so the
    // product is part of what "verified" means.
    let options = LicenseVerifyOptions {
        expected_product_id: Some(product_id),
        require_encrypted: true,
        // The file this checkout produced has a signed `exp` (the `ttl`
        // above, capped at the licence's own expiry). Requiring one means a
        // file that never expires is refused. Drop this line only if the
        // application deliberately supports perpetual licences offline.
        require_expiry: true,
        ..Default::default()
    };

    match verify_license_file_with_key_set_options(&pem, &keys, Some(&license_key), &options) {
        Ok(verified) => println!(
            "verified offline: license {} for product {:?}, file valid until unix {:?}",
            verified.license.id, verified.license.attributes.product_id, verified.claims.exp
        ),
        // The file is authentic but the licence is out of standing. The error
        // carries the verified file, so a grace period can still read the
        // signed limits.
        Err(CheckoutError::LicenseExpired(file)) => println!(
            "license {} expired (max machines {:?})",
            file.license.id, file.license.attributes.max_machines
        ),
        Err(err) => return Err(err.into()),
    }

    // `meta.exp` is the signed expiry of this *file*; the envelope's
    // `ttl`/`expiry` are metadata anyone holding the file can edit. Use the
    // `_at` variants to pass a trusted clock instead of the local one.
    Ok(())
}
