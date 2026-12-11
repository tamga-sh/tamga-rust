//! Default payloads for the file builders: the fields the verifiers require,
//! every one of them overridable.

use serde_json::{json, Map, Value};
use uuid::Uuid;

/// The licence key a default [`LicensePayload`] carries.
pub const DEFAULT_LICENSE_KEY: &str = "TAMGA-TEST-LICENSE-KEY-0001";

/// The fingerprint a default [`MachinePayload`] carries.
pub const DEFAULT_FINGERPRINT: &str = "fp-test-0001";

/// How long a default [`FileClaims`] stays valid after `iat`: 24 hours.
pub const DEFAULT_TTL_SECS: i64 = 86_400;

/// A fixed timestamp for the attributes the verifiers parse but never judge.
const CREATED: &str = "2026-01-01T00:00:00Z";

pub(crate) const ACCOUNT_ID: Uuid = Uuid::from_u128(0x01936f3e_0000_7000_8000_00000000a001);
pub(crate) const LICENSE_ID: Uuid = Uuid::from_u128(0x01936f3e_0000_7000_8000_00000000b001);
pub(crate) const POLICY_ID: Uuid = Uuid::from_u128(0x01936f3e_0000_7000_8000_00000000c001);
pub(crate) const PRODUCT_ID: Uuid = Uuid::from_u128(0x01936f3e_0000_7000_8000_00000000d001);
pub(crate) const MACHINE_ID: Uuid = Uuid::from_u128(0x01936f3e_0000_7000_8000_00000000e001);

/// Merges `overrides` over `base`, member by member: an override replaces the
/// attribute of the same name (including with `null`) and adds new ones.
fn merged(mut base: Map<String, Value>, overrides: &Map<String, Value>) -> Value {
    for (name, value) in overrides {
        base.insert(name.clone(), value.clone());
    }
    Value::Object(base)
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => unreachable!("every default attribute set is a JSON object"),
    }
}

/// The signed `meta` of a licence or machine file.
///
/// The verifiers read `iat`, `exp`, `jti` and `kid` from it; `exp` is optional
/// (a file checked out without a `ttl` never expires).
#[derive(Debug, Clone)]
pub struct FileClaims {
    /// Issued-at, Unix seconds.
    pub iat: i64,
    /// Expiry, Unix seconds; `None` signs no `exp`, a file that never expires.
    pub exp: Option<i64>,
    /// Unique id of the file; a fresh UUIDv7 per default value.
    pub jti: String,
    /// The `kid` claim. `None` (the default) names the key that signs the
    /// file, as the server does; `Some` is for tests of a mislabelled file.
    pub kid: Option<String>,
    /// Extra members merged into `meta`, replacing a default of the same name.
    pub extra: Map<String, Value>,
}

impl FileClaims {
    /// Claims issued at `iat` and valid for [`DEFAULT_TTL_SECS`] from then.
    pub fn issued_at(iat: i64) -> Self {
        FileClaims {
            iat,
            exp: Some(iat.saturating_add(DEFAULT_TTL_SECS)),
            jti: Uuid::now_v7().to_string(),
            kid: None,
            extra: Map::new(),
        }
    }

    /// [`FileClaims::issued_at`] the current system time.
    pub fn now() -> Self {
        Self::issued_at(crate::checkout::license_file::unix_now())
    }

    pub(crate) fn to_value(&self, signer_kid: &str) -> Value {
        let mut meta = Map::new();
        meta.insert("iat".into(), json!(self.iat));
        if let Some(exp) = self.exp {
            meta.insert("exp".into(), json!(exp));
        }
        meta.insert("jti".into(), json!(self.jti));
        meta.insert(
            "kid".into(),
            json!(self.kid.as_deref().unwrap_or(signer_kid)),
        );
        merged(meta, &self.extra)
    }
}

/// A licence file's payload, `{"data": <licence resource>, "meta": <claims>}`.
///
/// [`LicensePayload::now`] is a minimal valid one: an active, unsuspended
/// licence with two entitlements, valid for 24 hours. Every field is public;
/// [`LicensePayload::attributes`] reaches any attribute that has no field of
/// its own (`max_machines`, `owner_id`, `scheme`, …), and replaces a default
/// of the same name.
#[derive(Debug, Clone)]
pub struct LicensePayload {
    /// The licence id (`data.id`).
    pub id: Uuid,
    /// The product the licence belongs to.
    pub product_id: Uuid,
    /// The licence's policy.
    pub policy_id: Uuid,
    /// The licence key. A plain file carries it; an encrypted file is
    /// encrypted under a key derived from it
    /// ([`encrypted_license_file`](super::encrypted_license_file)).
    pub key: String,
    /// The licence's `name`.
    pub name: Option<String>,
    /// The licence's `status`, such as `ACTIVE` or `EXPIRED`.
    pub status: String,
    /// The licence's own expiry, `None` for a licence that never expires.
    pub expiry: Option<jiff::Timestamp>,
    /// Whether the licence is suspended.
    pub suspended: bool,
    /// The entitlement codes the licence holds.
    pub entitlements: Vec<String>,
    /// The licence's `metadata` object.
    pub metadata: Value,
    /// Attributes merged over the defaults above.
    pub attributes: Map<String, Value>,
    /// The signed claims (`meta`).
    pub claims: FileClaims,
}

impl LicensePayload {
    /// A valid payload issued at `iat` (Unix seconds); use it with the `_at`
    /// verifiers when a test must not read the wall clock.
    pub fn issued_at(iat: i64) -> Self {
        LicensePayload {
            id: LICENSE_ID,
            product_id: PRODUCT_ID,
            policy_id: POLICY_ID,
            key: DEFAULT_LICENSE_KEY.to_string(),
            name: Some("Test Licence".to_string()),
            status: "ACTIVE".to_string(),
            expiry: None,
            suspended: false,
            entitlements: vec!["pro".to_string(), "sso".to_string()],
            metadata: json!({}),
            attributes: Map::new(),
            claims: FileClaims::issued_at(iat),
        }
    }

    /// A valid payload issued now.
    pub fn now() -> Self {
        Self::issued_at(crate::checkout::license_file::unix_now())
    }

    /// The licence resource alone (`data`), as the server serialises it.
    pub fn resource(&self) -> Value {
        let attributes = object(json!({
            "policy_id": self.policy_id, "product_id": self.product_id,
            "owner_id": null, "group_id": null, "environment_id": null,
            "name": self.name, "key": self.key, "status": self.status,
            "expiry": self.expiry.map(|e| e.to_string()),
            "suspended": self.suspended, "protected": false,
            "scheme": "ML_DSA_87_SIGN", "encrypted": false, "strict": false, "floating": false,
            "max_machines": null, "max_users": null, "max_cores": null, "max_memory": null,
            "max_disk": null, "max_processes": null,
            "entitlements": self.entitlements,
            "last_validated_at": null, "last_check_in_at": null, "last_check_out_at": null,
            "machines_count": 0, "metadata": self.metadata,
            "created": CREATED, "updated": CREATED,
        }));
        json!({
            "type": "licenses",
            "id": self.id,
            "attributes": merged(attributes, &self.attributes),
        })
    }

    /// The whole payload, with `signer_kid` as the `kid` claim unless
    /// [`FileClaims::kid`] overrides it.
    pub fn to_value(&self, signer_kid: &str) -> Value {
        json!({ "data": self.resource(), "meta": self.claims.to_value(signer_kid) })
    }
}

/// A machine file's payload, `{"data": <machine resource>, "meta": <claims>}`.
///
/// Same conventions as [`LicensePayload`]. The default machine belongs to the
/// default licence, so a default licence file and a default machine file
/// verify together.
#[derive(Debug, Clone)]
pub struct MachinePayload {
    /// The machine id (`data.id`).
    pub id: Uuid,
    /// The licence the machine belongs to.
    pub license_id: Uuid,
    /// The licence's policy.
    pub policy_id: Uuid,
    /// The machine's fingerprint; an encrypted file is encrypted under a key
    /// derived from it and the licence key.
    pub fingerprint: String,
    /// The machine's `hostname`.
    pub hostname: Option<String>,
    /// The machine's `platform`.
    pub platform: Option<String>,
    /// The machine's `cores`.
    pub cores: Option<i32>,
    /// The machine's `heartbeat_status` (`NOT_STARTED`, `ALIVE`, `DEAD`, …).
    pub heartbeat_status: String,
    /// Attributes merged over the defaults above.
    pub attributes: Map<String, Value>,
    /// The signed claims (`meta`).
    pub claims: FileClaims,
}

impl MachinePayload {
    /// A valid payload issued at `iat` (Unix seconds).
    pub fn issued_at(iat: i64) -> Self {
        MachinePayload {
            id: MACHINE_ID,
            license_id: LICENSE_ID,
            policy_id: POLICY_ID,
            fingerprint: DEFAULT_FINGERPRINT.to_string(),
            hostname: Some("test-host".to_string()),
            platform: Some("linux".to_string()),
            cores: Some(4),
            heartbeat_status: "ALIVE".to_string(),
            attributes: Map::new(),
            claims: FileClaims::issued_at(iat),
        }
    }

    /// A valid payload issued now.
    pub fn now() -> Self {
        Self::issued_at(crate::checkout::license_file::unix_now())
    }

    /// The machine resource alone (`data`), as the server serialises it.
    pub fn resource(&self) -> Value {
        let attributes = object(json!({
            "license_id": self.license_id, "policy_id": self.policy_id,
            "owner_id": null, "group_id": null, "environment_id": null,
            "fingerprint": self.fingerprint, "cores": self.cores, "memory": null, "disk": null,
            "ip": null, "hostname": self.hostname, "platform": self.platform, "name": null,
            "heartbeat_status": self.heartbeat_status, "last_heartbeat_at": null,
            "next_heartbeat_at": null, "last_check_out_at": null, "metadata": {},
            "created": CREATED, "updated": CREATED,
        }));
        json!({
            "type": "machines",
            "id": self.id,
            "attributes": merged(attributes, &self.attributes),
        })
    }

    /// The whole payload, with `signer_kid` as the `kid` claim unless
    /// [`FileClaims::kid`] overrides it.
    pub fn to_value(&self, signer_kid: &str) -> Value {
        json!({ "data": self.resource(), "meta": self.claims.to_value(signer_kid) })
    }
}
