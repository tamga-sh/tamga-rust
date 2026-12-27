//! Installation identity and the heartbeat sequence, for hosts with no usable
//! hardware identifier (containers, virtual machines).
//!
//! A random id is generated once per installation and kept, together with the
//! latest heartbeat sequence, in one record behind the offline activator's
//! [`StateBackend`]. Because both live in that record, a copied data directory
//! carries both, and the server notices the copies presenting values the other
//! has used up. Processes sharing one record take turns under the backend's
//! lock, which is held across a heartbeat. The boot nonce is the opposite: it belongs to the running process
//! and is never stored.
//!
//! ```no_run
//! # async fn example(client: tamga::Client, license_id: uuid::Uuid) -> Result<(), Box<dyn std::error::Error>> {
//! use tamga::installation::InstallationIdentity;
//!
//! let identity = InstallationIdentity::in_directory("/var/lib/myapp/tamga")?;
//! client
//!     .activate_machine(license_id, &identity, Default::default(), None, true)
//!     .await?;
//! # let machine_id = uuid::Uuid::nil();
//! // every third of the heartbeat window
//! let beat = client.ping_heartbeat_with_sequence(machine_id, &identity).await?;
//! println!("{:?}", beat.status);
//! # Ok(()) }
//! ```

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::fingerprint::FingerprintInput;
use crate::models::machine::MachineResource;
use crate::offline::{FileStateBackend, StateBackend};
use crate::TamgaError;

/// The record's file name under [`InstallationIdentity::in_directory`].
const FILE_NAME: &str = "installation-identity-rust-v1.bin";
const SCHEME: &str = "tamga-install-v1";
const SOURCE: &str = "installation-id";
/// The server's bound on a sequence value.
const SEQUENCE_MAX: usize = 128;

/// hex(SHA-256(`"tamga-install-v1:"` + the lower-case installation id)).
#[must_use]
pub fn installation_fingerprint(installation_id: Uuid) -> String {
    let digest = Sha256::digest(format!("{SCHEME}:{installation_id}").as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Why an identity could not be opened or a sequenced heartbeat completed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InstallationError {
    /// The request itself failed.
    #[error(transparent)]
    Api(#[from] TamgaError),
    /// The state backend could not lock, read or write the record.
    #[error("installation identity storage failed: {0}")]
    Storage(#[source] std::io::Error),
    /// Something is stored but it is not an installation identity. It is never
    /// replaced silently, since a new identity takes another seat; delete the
    /// record to start over.
    #[error("the stored record is not an installation identity")]
    Corrupt,
    /// No operating-system randomness was available.
    #[error("no operating-system randomness was available")]
    Rng,
    /// The server accepted the heartbeat but the new sequence could not be
    /// stored.
    #[error("the new heartbeat sequence could not be stored: {source}")]
    SequenceNotStored {
        /// The answer to the accepted heartbeat.
        heartbeat: Box<HeartbeatSequence>,
        /// What the backend reported.
        #[source]
        source: std::io::Error,
    },
}

/// What the server made of a presented sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeartbeatSequenceStatus {
    /// The first sequenced heartbeat of this machine.
    Enrolled,
    /// The expected value.
    Ok,
    /// A value that was already used.
    Duplicate,
    /// A value older than the last one.
    Regressed,
    /// A value never issued for this machine.
    Unknown,
    /// No value was sent although the machine has a sequence.
    Reset,
    /// A status this version of the crate does not know.
    Unrecognized(String),
}

impl From<String> for HeartbeatSequenceStatus {
    fn from(value: String) -> Self {
        match value.as_str() {
            "ENROLLED" => Self::Enrolled,
            "OK" => Self::Ok,
            "DUPLICATE" => Self::Duplicate,
            "REGRESSED" => Self::Regressed,
            "UNKNOWN" => Self::Unknown,
            "RESET" => Self::Reset,
            _ => Self::Unrecognized(value),
        }
    }
}

/// The answer to a sequenced heartbeat.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HeartbeatSequence {
    /// The updated machine.
    pub machine: MachineResource,
    /// `meta.sequence_status`; `None` from a server without sequences.
    pub status: Option<HeartbeatSequenceStatus>,
}

/// The stored record. The sequence belongs to one machine: sent for another one
/// it would look like a forged value to the server.
#[derive(Serialize, Deserialize)]
struct Record {
    v: u8,
    installation_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sequence: Option<String>,
}

/// The locked record of one heartbeat. Dropping it releases the lock and
/// leaves the stored sequence as it was.
pub(crate) struct BeatTurn {
    next: oneshot::Sender<String>,
    task: JoinHandle<Result<(), InstallationError>>,
}

impl BeatTurn {
    /// Stores the sequence the server answered, then releases the lock.
    pub(crate) async fn store(self, sequence: String) -> std::io::Result<()> {
        if sequence.len() > SEQUENCE_MAX {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the server returned an unusable heartbeat sequence",
            ));
        }
        // A failed send means the task is gone; joining it says why.
        let sent = self.next.send(sequence);
        match self.task.await.map_err(std::io::Error::other)? {
            Ok(()) if sent.is_ok() => Ok(()),
            Ok(()) => Err(std::io::Error::other("the sequence was not stored")),
            Err(InstallationError::Storage(err)) => Err(err),
            Err(err) => Err(std::io::Error::other(err)),
        }
    }
}

/// A persistent installation id and the fingerprint derived from it.
///
/// Pass `&identity` where [`crate::Client::activate_machine`] takes a
/// fingerprint, and it sends
/// `metadata.fingerprint = {"scheme":"tamga-install-v1","source":"installation-id"}`.
///
/// A sequenced heartbeat occupies one blocking-pool thread for as long as its
/// request runs, so leave `max_blocking_threads` room for the DNS lookup that
/// request needs.
pub struct InstallationIdentity {
    id: Uuid,
    fingerprint: String,
    backend: Arc<dyn StateBackend>,
    /// Held across a heartbeat: two concurrent ones would present one value.
    ping: tokio::sync::Mutex<()>,
}

impl InstallationIdentity {
    /// Loads the identity from `backend`, or creates and stores one when
    /// nothing is stored. Give it a record of its own, never the offline
    /// activator's.
    ///
    /// This blocks on the backend's lock and I/O; from async code, call it
    /// through `tokio::task::spawn_blocking`.
    ///
    /// # Errors
    ///
    /// [`InstallationError::Storage`], [`InstallationError::Corrupt`] or
    /// [`InstallationError::Rng`].
    pub fn load_or_create(backend: impl StateBackend + 'static) -> Result<Self, InstallationError> {
        let id = {
            // Two processes starting together must not mint two identities.
            let _guard = backend.lock().map_err(InstallationError::Storage)?;
            match load(&backend)? {
                Some(record) => record.installation_id,
                None => {
                    let mut bytes = [0u8; 16];
                    getrandom::fill(&mut bytes).map_err(|_| InstallationError::Rng)?;
                    let id = uuid::Builder::from_random_bytes(bytes).into_uuid();
                    let record = Record {
                        v: 1,
                        installation_id: id,
                        machine_id: None,
                        sequence: None,
                    };
                    store(&backend, &record).map_err(InstallationError::Storage)?;
                    // A backend whose lock excludes nobody: adopt whatever is
                    // stored now, another process's id if it wrote later.
                    load(&backend)?
                        .ok_or_else(|| {
                            InstallationError::Storage(std::io::Error::other(
                                "the state backend did not keep the installation identity",
                            ))
                        })?
                        .installation_id
                }
            }
        };
        Ok(Self {
            id,
            fingerprint: installation_fingerprint(id),
            backend: Arc::new(backend),
            ping: tokio::sync::Mutex::new(()),
        })
    }

    /// [`Self::load_or_create`] over a file in `dir`
    /// (`installation-identity-rust-v1.bin`).
    ///
    /// # Errors
    ///
    /// As [`Self::load_or_create`].
    pub fn in_directory(dir: impl AsRef<Path>) -> Result<Self, InstallationError> {
        Self::load_or_create(FileStateBackend::named(dir, FILE_NAME))
    }

    /// The installation id.
    #[must_use]
    pub fn installation_id(&self) -> Uuid {
        self.id
    }

    /// The machine fingerprint derived from it.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Locks the record and reads the sequence to present for `machine_id`.
    /// Both happen on a blocking thread, which keeps the lock until the returned
    /// turn is stored or dropped, so processes sharing the record take turns.
    pub(crate) async fn begin_beat(
        &self,
        machine_id: Uuid,
    ) -> Result<(Option<String>, BeatTurn), InstallationError> {
        let backend = Arc::clone(&self.backend);
        let id = self.id;
        let (current_tx, current_rx) = oneshot::channel();
        let (next_tx, next_rx) = oneshot::channel::<String>();
        let task = tokio::task::spawn_blocking(move || {
            let _guard = backend.lock().map_err(InstallationError::Storage)?;
            let current = load(backend.as_ref())?
                .filter(|r| r.installation_id == id && r.machine_id == Some(machine_id))
                .and_then(|r| r.sequence);
            if current_tx.send(current).is_err() {
                return Ok(());
            }
            // A dropped sender means there is nothing to store.
            let Ok(sequence) = next_rx.blocking_recv() else {
                return Ok(());
            };
            let record = Record {
                v: 1,
                installation_id: id,
                machine_id: Some(machine_id),
                sequence: Some(sequence),
            };
            store(backend.as_ref(), &record).map_err(InstallationError::Storage)
        });
        match current_rx.await {
            Ok(current) => Ok((
                current,
                BeatTurn {
                    next: next_tx,
                    task,
                },
            )),
            // The task ended before answering: it says why.
            Err(_) => Err(match task.await {
                Ok(Err(err)) => err,
                Ok(Ok(())) => InstallationError::Storage(std::io::Error::other(
                    "the state backend gave no answer",
                )),
                Err(join) => InstallationError::Storage(std::io::Error::other(join)),
            }),
        }
    }

    pub(crate) async fn ping_lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.ping.lock().await
    }
}

impl std::fmt::Debug for InstallationIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallationIdentity")
            .field("installation_id", &self.id)
            .finish_non_exhaustive()
    }
}

impl From<&InstallationIdentity> for FingerprintInput {
    fn from(identity: &InstallationIdentity) -> Self {
        FingerprintInput::described(
            identity.fingerprint.clone(),
            serde_json::json!({ "scheme": SCHEME, "source": SOURCE }),
        )
    }
}

fn load(backend: &(impl StateBackend + ?Sized)) -> Result<Option<Record>, InstallationError> {
    let bytes = match backend.load() {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
            return Err(InstallationError::Corrupt)
        }
        Err(err) => return Err(InstallationError::Storage(err)),
    };
    bytes
        .map(|bytes| match serde_json::from_slice::<Record>(&bytes) {
            Ok(record) if record.v == 1 => Ok(record),
            _ => Err(InstallationError::Corrupt),
        })
        .transpose()
}

fn store(backend: &(impl StateBackend + ?Sized), record: &Record) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    backend.store(&bytes)
}

/// The boot nonce: random per process, never stored. A forked child is another
/// process and gets its own.
pub(crate) fn boot_nonce() -> Result<String, InstallationError> {
    static NONCE: std::sync::Mutex<Option<(u32, String)>> = std::sync::Mutex::new(None);
    let mut held = NONCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let pid = std::process::id();
    if let Some((owner, nonce)) = held.as_ref() {
        if *owner == pid {
            return Ok(nonce.clone());
        }
    }
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| InstallationError::Rng)?;
    let nonce: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    *held = Some((pid, nonce.clone()));
    Ok(nonce)
}
