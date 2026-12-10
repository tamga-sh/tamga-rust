//! The "Secure integration checklist" from the README, end to end: a
//! product-pinned client, signed validation replies, licence and machine
//! verified together offline against keys compiled into the build.
//!
//! ```bash
//! TAMGA_ACCOUNT_ID=... TAMGA_HOST=api.tamga.sh TAMGA_PRODUCT_ID=... \
//!     TAMGA_LICENSE_ID=... TAMGA_LICENSE_KEY=... TAMGA_MACHINE_ID=... \
//!     TAMGA_FINGERPRINT=... TAMGA_ML_DSA_PUBKEY_B64=CURRENT \
//!     TAMGA_ML_DSA_RETIRED_PUBKEYS_B64=OLD1,OLD2 \
//!     cargo run --example secure_integration
//! ```
//!
//! The keys are the account's ML-DSA-87 public keys (SPKI DER, base64): the
//! active one, and the retired ones (optional, comma-separated).

use tamga::checkout::key_set::SigningKeySet;
use tamga::checkout::options::LicenseVerifyOptions;
use tamga::checkout::pair::verify_license_and_machine;
use tamga::response_signature::ResponseSigning;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let account_id = std::env::var("TAMGA_ACCOUNT_ID")?;
    let host = std::env::var("TAMGA_HOST").unwrap_or_else(|_| "api.tamga.sh".to_string());
    let product_id: uuid::Uuid = std::env::var("TAMGA_PRODUCT_ID")?.parse()?;
    let license_id: uuid::Uuid = std::env::var("TAMGA_LICENSE_ID")?.parse()?;
    let machine_id: uuid::Uuid = std::env::var("TAMGA_MACHINE_ID")?.parse()?;
    let license_key = std::env::var("TAMGA_LICENSE_KEY")?;
    let fingerprint = std::env::var("TAMGA_FINGERPRINT")?;

    // 1. Keys compiled into the build: current key plus every retired one.
    //    Never fetched at runtime, never merged with fetched keys. Retired
    //    keys verify old files, never a signed validation reply.
    let retired_b64 = std::env::var("TAMGA_ML_DSA_RETIRED_PUBKEYS_B64").unwrap_or_default();
    let keys = SigningKeySet::from_public_keys([std::env::var("TAMGA_ML_DSA_PUBKEY_B64")?])?
        .with_retired_public_keys(retired_b64.split(',').filter(|key| !key.is_empty()))?;

    // 3. Product-pinned client, 4. signed validation replies (required).
    let config = ClientConfig::builder(account_id, host)
        .auth(AuthTransport::License(license_key.clone()))
        .product_id(product_id)
        .response_signing(ResponseSigning::new(keys.clone(), true))
        .build();
    let client = Client::new(config)?;

    // Online: scoped to the pinned product, reply signature verified, and a
    // licence of another product reported as PRODUCT_SCOPE_MISMATCH.
    let online = client.validate_by_key(&license_key, None).await?;
    println!("online verdict: {:?}", online.meta.code);

    // Offline, 2: both files, cross-checked, encrypted, with an expiry.
    let lic = client
        .check_out_license(license_id, None, Some(86_400))
        .await?;
    let mach = client
        .check_out_machine(machine_id, None, Some(86_400))
        .await?;
    let options = LicenseVerifyOptions {
        expected_product_id: Some(product_id),
        require_encrypted: true,
        require_expiry: true,
        // 5. Gate features on the signed list, never on `included`.
        required_entitlements: Some(vec!["pro".to_string()]),
        ..Default::default()
    };
    let pair =
        verify_license_and_machine(&lic, &mach, &license_key, &fingerprint, &keys, &options)?;
    println!(
        "offline: license {} on machine {}",
        pair.license.license.id, pair.machine.machine.id
    );
    Ok(())
}
