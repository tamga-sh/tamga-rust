//! Behavioural tests of the offline module, built on the test signer. Wire-format
//! interop is pinned separately by the vector tests in `tests/`.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use base64::Engine as _;
use serde_json::Value;
use uuid::Uuid;

use super::state::{Sealer, StateRecord};
use super::*;
use crate::checkout::key_set::SigningKeySet;
use crate::testing::{
    build_offline_bundle, LicensePayload, MachinePayload, OfflineBundleParams, TestKey,
};

pub(super) const NOW: i64 = 1_800_000_000;
pub(super) const ACCOUNT: Uuid = Uuid::from_u128(0x01936f2a_0000_7000_8000_000000000004);
pub(super) const FINGERPRINT: &str = "fp-unit-test-1";

pub(super) struct Fx {
    pub(super) key: TestKey,
    pub(super) backend: Arc<MemoryStateBackend>,
    clock: Arc<AtomicI64>,
    act: OfflineActivator,
}

pub(super) fn license() -> LicensePayload {
    LicensePayload::issued_at(NOW)
}

pub(super) fn config(
    fx_key: &TestKey,
    backend: Arc<dyn StateBackend>,
    clock: Arc<AtomicI64>,
) -> OfflineConfig {
    let lic = license();
    OfflineConfig::new(
        ACCOUNT,
        lic.product_id,
        lic.key,
        FINGERPRINT,
        SigningKeySet::from_public_keys([fx_key.public_b64()]).unwrap(),
    )
    .state_backend(backend)
    .clock(Arc::new(move || clock.load(Ordering::SeqCst)))
}

pub(super) fn fixture_with(tweak: impl FnOnce(OfflineConfig) -> OfflineConfig) -> Fx {
    let key = TestKey::generate();
    let backend = Arc::new(MemoryStateBackend::new());
    let clock = Arc::new(AtomicI64::new(NOW));
    let cfg = tweak(config(&key, backend.clone(), clock.clone()));
    Fx {
        act: OfflineActivator::new(cfg).unwrap(),
        key,
        backend,
        clock,
    }
}

pub(super) fn fixture() -> Fx {
    fixture_with(|c| c)
}

impl Fx {
    pub(super) fn set_now(&self, t: i64) {
        self.clock.store(t, Ordering::SeqCst);
    }

    pub(super) fn sealer(&self) -> Sealer {
        Sealer::new(&license().key, ACCOUNT, license().product_id, FINGERPRINT).unwrap()
    }

    pub(super) fn record(&self) -> StateRecord {
        self.sealer()
            .open(&self.backend.snapshot().expect("a record"))
            .unwrap()
    }

    pub(super) fn params(&self, req: &OfflineRequest, iat: i64) -> OfflineBundleParams {
        OfflineBundleParams::answering(
            &req.text,
            LicensePayload::issued_at(iat),
            MachinePayload::issued_at(iat),
            iat,
        )
    }

    pub(super) fn bundle_for(&self, req: &OfflineRequest, iat: i64) -> String {
        build_offline_bundle(&self.key, &self.params(req, iat))
    }

    /// A bundle for another machine of the same licence, so it voids no
    /// receipt of the default machine (A40).
    pub(super) fn bundle_for_machine(&self, req: &OfflineRequest, iat: i64, n: u128) -> String {
        let mut params = self.params(req, iat);
        params.machine.id = Uuid::from_u128(0x01936f2a_0000_7000_8000_0000_0000_0000 + n);
        build_offline_bundle(&self.key, &params)
    }

    pub(super) fn request(&self, kind: RequestKind) -> OfflineRequest {
        self.act
            .create_request(kind, MachineInfo::default())
            .unwrap()
    }

    /// Activates at the current clock and returns the verified result and bundle.
    pub(super) fn activate(&self) -> (VerifiedOffline, String) {
        let req = self.request(RequestKind::Activate);
        let bundle = self.bundle_for(&req, self.clock.load(Ordering::SeqCst));
        (self.act.import_bundle(&bundle).unwrap(), bundle)
    }
}

pub(super) fn request_json(req: &OfflineRequest) -> Value {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let body = req.text.strip_prefix(REQUEST_PREFIX).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap()
}

pub(super) fn code(err: &OfflineError) -> &'static str {
    err.code().unwrap_or("-")
}

mod concurrency;
mod config;
mod deactivation;
mod import;
mod keys_and_time;
mod lifecycle;
mod no_panic;
mod renewal;
mod request;
mod secrets;
mod server_minted;
mod state;
mod time;
mod vectors;

/// A scratch directory that is removed when it goes out of scope, on a panic
/// too, whatever the test did to its permissions. It does not create the
/// directory; the test (or the backend under test) does.
#[derive(Debug)]
pub(crate) struct Scratch(std::path::PathBuf);

impl Scratch {
    pub(crate) fn new(tag: &str) -> Self {
        Scratch(std::env::temp_dir().join(format!("tamga-offline-{tag}-{}", Uuid::now_v7())))
    }
}

impl std::ops::Deref for Scratch {
    type Target = std::path::Path;

    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for Scratch {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        reopen(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Gives back the permissions a test took away, so the removal can reach
/// everything. Links are left alone.
fn reopen(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        let mode = if meta.is_dir() { 0o700 } else { 0o600 };
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        if meta.is_dir() {
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    reopen(&entry.path());
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}
