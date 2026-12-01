//! Verify options and the checks they drive (contract B3 and B4).
//!
//! The options only add requirements. The checks that are always on (plain
//! `.lic` key compare, plain `.mach` fingerprint compare, `iat` sanity,
//! signed identifiers present) have no switch.

use crate::checkout::license_file::{LicenseFileClaims, CLOCK_SKEW_TOLERANCE_SECS};
use crate::error::CheckoutError;

/// What a licence file must satisfy beyond a valid signature.
///
/// Build one with struct-update syntax from [`Default`]:
///
/// ```
/// use tamga::checkout::options::LicenseVerifyOptions;
///
/// let options = LicenseVerifyOptions {
///     expected_product_id: Some(uuid::Uuid::nil()),
///     require_encrypted: true,
///     require_expiry: true,
///     ..Default::default()
/// };
/// assert!(options.enforce_license_state);
/// ```
#[derive(Debug, Clone)]
pub struct LicenseVerifyOptions {
    /// The product the licence must belong to
    /// ([`CheckoutError::ProductMismatch`]). Set it: one account's signing key
    /// signs every product's licences, so a licence for another product of the
    /// same account verifies.
    pub expected_product_id: Option<uuid::Uuid>,
    /// Policies the licence may use ([`CheckoutError::PolicyMismatch`]).
    pub expected_policy_ids: Option<Vec<uuid::Uuid>>,
    /// Refuse a plain (`base64+...`) file ([`CheckoutError::EncryptionRequired`]).
    /// Default `false`; set it to `true`. A plain file is readable by anyone
    /// holding it, and the key compare (which runs only when you pass a
    /// licence key and the file carries one) is the only thing binding it to
    /// the licence key you hold, so without this option a plain file is not
    /// tied to any holder.
    pub require_encrypted: bool,
    /// Refuse a file with no signed `exp` ([`CheckoutError::ExpiryRequired`]).
    /// Default `false`; set it to `true` unless the application deliberately
    /// supports perpetual licences offline. A file's `exp` never outlives the
    /// licence's own expiry, so only a licence that never expires, checked out
    /// without a `ttl`, yields a file with none — which then never expires
    /// either, on purpose: a site that cannot reach Tamga keeps its licence
    /// for the whole term. Pass a `ttl` at checkout and set this when you want
    /// a bounded offline period.
    pub require_expiry: bool,
    /// Refuse a suspended licence ([`CheckoutError::LicenseSuspended`]) and a
    /// licence whose signed `expiry` passed more than 60 seconds ago
    /// ([`CheckoutError::LicenseExpired`]). Default `true`.
    ///
    /// Both errors carry the verified file, so an application with a grace
    /// period can catch them and keep reading the signed limits.
    pub enforce_license_state: bool,
    /// Entitlement codes the licence must carry
    /// ([`CheckoutError::EntitlementsMissing`]), compared exactly. A file that
    /// carries no `entitlements` list at all is
    /// [`CheckoutError::EntitlementsUnavailable`]: it fails closed.
    pub required_entitlements: Option<Vec<String>>,
}

impl Default for LicenseVerifyOptions {
    fn default() -> Self {
        LicenseVerifyOptions {
            expected_product_id: None,
            expected_policy_ids: None,
            require_encrypted: false,
            require_expiry: false,
            enforce_license_state: true,
            required_entitlements: None,
        }
    }
}

/// What a machine file must satisfy beyond a valid signature.
#[derive(Debug, Clone, Default)]
pub struct MachineVerifyOptions {
    /// The licence the machine must belong to
    /// ([`CheckoutError::LicenseMismatch`]). The ids themselves are required
    /// of every verified `.mach` whether or not this is set.
    pub expected_license_id: Option<uuid::Uuid>,
    /// Policies the machine may belong to ([`CheckoutError::PolicyMismatch`]).
    pub expected_policy_ids: Option<Vec<uuid::Uuid>>,
    /// Refuse a plain file ([`CheckoutError::EncryptionRequired`]).
    pub require_encrypted: bool,
    /// Refuse a file with no signed `exp` ([`CheckoutError::ExpiryRequired`]).
    pub require_expiry: bool,
}

/// Compares two secrets without an early exit on the first differing byte.
pub(crate) fn secrets_equal(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq as _;
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// An absent signed identifier is a payload error: the server always signs it.
pub(crate) fn require_signed<T: Copy>(
    value: Option<T>,
    field: &'static str,
) -> Result<T, CheckoutError> {
    value.ok_or_else(|| {
        CheckoutError::InvalidJson(<serde_json::Error as serde::de::Error>::missing_field(
            field,
        ))
    })
}

/// `iat` not in the future, `exp` present when required and not passed.
pub(crate) fn check_claims(
    claims: &LicenseFileClaims,
    now_unix: i64,
    require_expiry: bool,
) -> Result<(), CheckoutError> {
    if claims.iat > now_unix.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
        return Err(CheckoutError::FileNotYetValid { iat: claims.iat });
    }
    let Some(exp) = claims.exp else {
        return if require_expiry {
            Err(CheckoutError::ExpiryRequired)
        } else {
            Ok(())
        };
    };
    if now_unix.saturating_sub(CLOCK_SKEW_TOLERANCE_SECS) > exp {
        return Err(CheckoutError::Expired { exp });
    }
    Ok(())
}

/// `policy_id` must be one of `allowed`, when a set was supplied.
pub(crate) fn check_policy(
    policy_id: uuid::Uuid,
    allowed: Option<&[uuid::Uuid]>,
) -> Result<(), CheckoutError> {
    match allowed {
        Some(ids) if !ids.contains(&policy_id) => Err(CheckoutError::PolicyMismatch),
        _ => Ok(()),
    }
}
