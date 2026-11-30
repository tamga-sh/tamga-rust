//! [`verify_license_and_machine`]: the single entry point that proves a `.lic`
//! and a `.mach` belong together and to this machine (contract B4).
//!
//! Verifying the two files separately proves each is authentic, not that they
//! match: a machine file from another licence of the same account verifies
//! fine on its own. This helper adds the cross-checks.

use crate::checkout::key_set::SigningKeySet;
use crate::checkout::license_file::{
    unix_now, verify_license_file_with_key_set_options_at, VerifiedLicenseFile,
};
use crate::checkout::machine_file::{
    verify_machine_file_with_key_set_options_at, VerifiedMachineFile,
};
use crate::checkout::options::{LicenseVerifyOptions, MachineVerifyOptions};
use crate::error::CheckoutError;

/// A licence file and a machine file that verified together.
#[derive(Debug, Clone)]
pub struct VerifiedPair {
    /// The verified licence file.
    pub license: VerifiedLicenseFile,
    /// The verified machine file.
    pub machine: VerifiedMachineFile,
}

/// Verifies a `.lic` and a `.mach` against `keys`, then requires them to
/// belong together.
///
/// The licence file is verified with `options` exactly as
/// [`verify_license_file_with_key_set_options_at`] would. The machine file is
/// verified with the same `require_encrypted` and `require_expiry`, then:
///
/// - its `license_id` must be the licence's id
///   ([`CheckoutError::LicenseMismatch`]);
/// - its `policy_id` must be the licence's `policy_id`
///   ([`CheckoutError::PolicyMismatch`]);
/// - its fingerprint must be `fingerprint` ([`CheckoutError::FingerprintMismatch`]).
///
/// Only Ed25519-signed machine files verify through a key set; see
/// [`crate::checkout::machine_file::verify_machine_file_with_key_set`].
///
/// `now_unix` should come from a clock you trust.
pub fn verify_license_and_machine_at(
    lic_pem: &str,
    mach_pem: &str,
    license_key: &str,
    fingerprint: &str,
    keys: &SigningKeySet,
    options: &LicenseVerifyOptions,
    now_unix: i64,
) -> Result<VerifiedPair, CheckoutError> {
    let license = verify_license_file_with_key_set_options_at(
        lic_pem,
        keys,
        Some(license_key),
        options,
        now_unix,
    )?;
    let machine_options = MachineVerifyOptions {
        expected_license_id: Some(license.license.id),
        expected_policy_ids: license.license.attributes.policy_id.map(|id| vec![id]),
        require_encrypted: options.require_encrypted,
        require_expiry: options.require_expiry,
    };
    let machine = verify_machine_file_with_key_set_options_at(
        mach_pem,
        keys,
        Some(license_key),
        Some(fingerprint),
        &machine_options,
        now_unix,
    )?;
    Ok(VerifiedPair { license, machine })
}

/// As [`verify_license_and_machine_at`], against the system clock. Prefer the
/// `_at` form with a clock you trust.
pub fn verify_license_and_machine(
    lic_pem: &str,
    mach_pem: &str,
    license_key: &str,
    fingerprint: &str,
    keys: &SigningKeySet,
    options: &LicenseVerifyOptions,
) -> Result<VerifiedPair, CheckoutError> {
    verify_license_and_machine_at(
        lic_pem,
        mach_pem,
        license_key,
        fingerprint,
        keys,
        options,
        unix_now(),
    )
}
