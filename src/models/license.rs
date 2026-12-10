//! `LicenseResource` — the JSON:API `licenses` resource.
//!
//! The field set matches the server's own `licenses` serializer. The licence
//! carries its `policy_id`, `product_id` and optional `owner_id`, `group_id`
//! and `environment_id` as plain attributes, and the server signs them into
//! a checked-out `.lic`. There is no `relationships` object on this resource.

/// The `licenses` JSON:API resource: `{ id, type, attributes }`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LicenseResource {
    /// UUIDv7 license ID.
    pub id: uuid::Uuid,
    /// Always `"licenses"`.
    #[serde(rename = "type")]
    pub resource_type: String,
    /// The resource's flat attribute bag — see [`LicenseAttributes`].
    pub attributes: LicenseAttributes,
}

/// Attributes of a [`LicenseResource`], matching the Tamga API's
/// `LicenseAttributes` field-for-field.
///
/// `Debug` prints `key` as `***`. `Serialize` writes it in full, because
/// round-tripping the resource must not lose data; do not log the serialized
/// form.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct LicenseAttributes {
    /// The policy this licence follows. Always present on a verified `.lic`
    /// (the server signs it); `None` only when an older server omitted it
    /// from an online response.
    #[serde(default)]
    pub policy_id: Option<uuid::Uuid>,
    /// The product this licence is for. Always present on a verified `.lic`;
    /// compare it with your own product id, because one account's signing key
    /// signs the licences of every product on it.
    #[serde(default)]
    pub product_id: Option<uuid::Uuid>,
    /// Owning user, if any.
    #[serde(default)]
    pub owner_id: Option<uuid::Uuid>,
    /// Owning group, if any.
    #[serde(default)]
    pub group_id: Option<uuid::Uuid>,
    /// Environment, if any.
    #[serde(default)]
    pub environment_id: Option<uuid::Uuid>,
    /// Optional display name.
    pub name: Option<String>,
    /// The raw license key string, if one is set (some licenses are
    /// keyless/token-only). Redacted in `Debug`.
    pub key: Option<String>,
    /// Server-computed status string (not the same enum as
    /// [`crate::models::validation::ValidationCode`] — this is the
    /// license's own state, e.g. `"ACTIVE"`/`"EXPIRED"`/`"SUSPENDED"`).
    pub status: String,
    /// Absolute expiry timestamp, if the license expires.
    pub expiry: Option<jiff::Timestamp>,
    /// Manually suspended by an account admin.
    pub suspended: bool,
    /// Whether checkout/download of this license's key is protected.
    pub protected: bool,
    /// Signing scheme — see [`crate::models::policy::LicenseScheme`]. `None`
    /// means `ML_DSA_87_SIGN`. Kept as the raw string, so an unrecognised
    /// value still deserialises.
    pub scheme: Option<String>,
    /// Whether checkout files for this license are encrypted by default.
    pub encrypted: bool,
    /// Strict mode flag (server-side semantics not yet SDK-relevant).
    pub strict: bool,
    /// Floating license flag (server-side semantics not yet SDK-relevant).
    pub floating: bool,
    /// Per-license override of `policy.max_machines`, if set.
    pub max_machines: Option<i32>,
    /// Per-license override of `policy.max_users`, if set.
    pub max_users: Option<i32>,
    /// Per-license core limit, if set.
    #[serde(default)]
    pub max_cores: Option<i32>,
    /// Per-license memory limit (megabytes), if set.
    #[serde(default)]
    pub max_memory: Option<i64>,
    /// Per-license disk limit (megabytes), if set.
    #[serde(default)]
    pub max_disk: Option<i64>,
    /// Per-license process limit, if set.
    #[serde(default)]
    pub max_processes: Option<i32>,
    /// Entitlement **codes**, sorted ascending. Present only in checkout
    /// payloads (a verified `.lic`), and `None` in a file an older server
    /// produced; `None` is "unknown", never "none held". Gate on it only
    /// through the signed file: entitlements under `included` are unsigned.
    #[serde(default)]
    pub entitlements: Option<Vec<String>>,
    /// Timestamp of the last successful validation, unless suppressed via
    /// `skip_touch`.
    pub last_validated_at: Option<jiff::Timestamp>,
    /// Timestamp of the last successful check-in.
    pub last_check_in_at: Option<jiff::Timestamp>,
    /// Timestamp of the last license-file checkout.
    pub last_check_out_at: Option<jiff::Timestamp>,
    /// Current count of activated machines.
    pub machines_count: i32,
    /// Arbitrary caller-set metadata.
    pub metadata: serde_json::Value,
    /// Creation timestamp.
    pub created: jiff::Timestamp,
    /// Last-updated timestamp.
    pub updated: jiff::Timestamp,
}

impl std::fmt::Debug for LicenseAttributes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LicenseAttributes")
            .field("policy_id", &self.policy_id)
            .field("product_id", &self.product_id)
            .field("owner_id", &self.owner_id)
            .field("group_id", &self.group_id)
            .field("environment_id", &self.environment_id)
            .field("name", &self.name)
            .field("key", &self.key.as_ref().map(|_| "***"))
            .field("status", &self.status)
            .field("expiry", &self.expiry)
            .field("suspended", &self.suspended)
            .field("protected", &self.protected)
            .field("scheme", &self.scheme)
            .field("encrypted", &self.encrypted)
            .field("strict", &self.strict)
            .field("floating", &self.floating)
            .field("max_machines", &self.max_machines)
            .field("max_users", &self.max_users)
            .field("max_cores", &self.max_cores)
            .field("max_memory", &self.max_memory)
            .field("max_disk", &self.max_disk)
            .field("max_processes", &self.max_processes)
            .field("entitlements", &self.entitlements)
            .field("last_validated_at", &self.last_validated_at)
            .field("last_check_in_at", &self.last_check_in_at)
            .field("last_check_out_at", &self.last_check_out_at)
            .field("machines_count", &self.machines_count)
            .field("metadata", &self.metadata)
            .field("created", &self.created)
            .field("updated", &self.updated)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn representative_license_json() -> serde_json::Value {
        serde_json::json!({
            "type": "licenses",
            "id": "01926b3e-0000-7000-8000-000000000000",
            "attributes": {
                "name": "Acme Corp",
                "key": "lic-abc123",
                "status": "ACTIVE",
                "expiry": null,
                "suspended": false,
                "protected": false,
                "scheme": null,
                "encrypted": false,
                "strict": false,
                "floating": false,
                "max_machines": null,
                "max_users": null,
                "last_validated_at": null,
                "last_check_in_at": null,
                "last_check_out_at": null,
                "machines_count": 0,
                "metadata": {},
                "created": "2026-01-01T00:00:00Z",
                "updated": "2026-01-01T00:00:00Z",
            }
        })
    }

    #[test]
    fn deserializes_representative_license_resource() {
        let resource: LicenseResource =
            serde_json::from_value(representative_license_json()).unwrap();
        assert_eq!(resource.resource_type, "licenses");
        assert_eq!(resource.attributes.name, Some("Acme Corp".to_string()));
        assert_eq!(resource.attributes.key, Some("lic-abc123".to_string()));
        assert_eq!(resource.attributes.status, "ACTIVE");
        assert!(!resource.attributes.suspended);
    }

    #[test]
    fn debug_output_redacts_the_license_key() {
        let resource: LicenseResource =
            serde_json::from_value(representative_license_json()).unwrap();
        let printed = format!("{resource:?} {:#?}", resource.attributes);
        assert!(!printed.contains("lic-abc123"), "{printed}");
        assert!(printed.contains("***"));
    }

    #[test]
    fn parses_the_ids_limits_and_entitlements_the_server_signs() {
        let mut json = representative_license_json();
        let attrs = json["attributes"].as_object_mut().unwrap();
        attrs.insert(
            "policy_id".into(),
            "01936f3e-0000-7000-8000-00000000c001".into(),
        );
        attrs.insert(
            "product_id".into(),
            "01936f3e-0000-7000-8000-00000000d001".into(),
        );
        attrs.insert(
            "owner_id".into(),
            "01936f3e-0000-7000-8000-00000000f001".into(),
        );
        attrs.insert("max_cores".into(), 8.into());
        attrs.insert("max_memory".into(), 16384.into());
        attrs.insert("max_disk".into(), 512000.into());
        attrs.insert("max_processes".into(), 4.into());
        attrs.insert("entitlements".into(), serde_json::json!(["a", "b"]));
        let a = serde_json::from_value::<LicenseResource>(json)
            .unwrap()
            .attributes;
        assert_eq!(
            a.product_id.unwrap().to_string(),
            "01936f3e-0000-7000-8000-00000000d001"
        );
        assert_eq!(
            a.policy_id.unwrap().to_string(),
            "01936f3e-0000-7000-8000-00000000c001"
        );
        assert!(a.owner_id.is_some() && a.group_id.is_none() && a.environment_id.is_none());
        assert_eq!(
            (a.max_cores, a.max_memory, a.max_disk, a.max_processes),
            (Some(8), Some(16384), Some(512000), Some(4))
        );
        assert_eq!(a.entitlements, Some(vec!["a".to_string(), "b".to_string()]));
    }

    #[test]
    fn a_licence_from_a_server_that_omits_the_new_fields_still_parses() {
        let a = serde_json::from_value::<LicenseResource>(representative_license_json())
            .unwrap()
            .attributes;
        assert!(a.product_id.is_none() && a.policy_id.is_none() && a.entitlements.is_none());
    }

    #[test]
    fn rejects_a_json_object_with_a_relationships_field_gracefully() {
        // The server never sends `relationships` on this resource (see
        // module doc comment), but if it ever did, `serde`'s default
        // behavior (ignore unknown fields) means this SDK wouldn't break —
        // proving we did NOT opt into `deny_unknown_fields`.
        let mut json = representative_license_json();
        json["relationships"] = serde_json::json!({ "policy": { "data": null } });
        let resource: Result<LicenseResource, _> = serde_json::from_value(json);
        assert!(resource.is_ok());
    }
}
