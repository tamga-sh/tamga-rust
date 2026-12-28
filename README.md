# tamga

[![Crates.io](https://img.shields.io/crates/v/tamga.svg)](https://crates.io/crates/tamga)
[![docs.rs](https://img.shields.io/docsrs/tamga)](https://docs.rs/tamga)
[![CI](https://github.com/tamga-sh/tamga-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/tamga-sh/tamga-rust/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

Official Rust SDK for Tamga. Integrate license activation, offline
verification, and machine management into your Rust applications.

> **Upgrade note: ML-DSA-87 only.** Every signature Tamga produces is now
> ML-DSA-87 (FIPS 204), a post-quantum signature: public keys are 2614-byte
> SPKI DER, signatures are 4627 bytes, and each format is signed under its own
> FIPS 204 context string. Ed25519, ECDSA and RSA are gone from the server and
> from this SDK, with no fallback and no transition period. If you embed a
> public key, **embed the account's new ML-DSA-87 key** from
> `GET /v1/accounts/{account}/signing-keys` (an entry with
> `algorithm: "ml_dsa_87"`; `Client::list_signing_keys` returns it). Files,
> offline proofs, response signatures and keys made by an older server no
> longer verify: upgrade the server, check licence and machine files out again,
> and ship a release that carries the new key. See
> [Upgrading from 0.8](#upgrading-from-08-ed25519--ecdsa--rsa).

## Install

```bash
cargo add tamga
```

The crate is published under the bare name `tamga`. It targets Rust 1.89 or
later (`rust-version` in `Cargo.toml`, enforced by a dedicated MSRV job in CI).
1.89 is the measured floor, not a round number: `aes` 0.9.4 and `uuid` 1.29.3
need 1.89 and `sha2` 0.11.3 needs 1.88, and a consumer on 1.88 fails to build
(measured, see CONTRIBUTING.md). Releases before 0.7.0 built on 1.85; 0.7.0
raised the floor because of the dependency versions the hardware-fingerprint
release moved to. A dependency's own requirement can rise later, so the MSRV job
pins the lockfile it checks. The ML-DSA-87 release did not raise it: the
signature code calls aws-lc through `aws-lc-sys` (MSRV 1.71), the same native
library the previous releases already built through `aws-lc-rs`, so the build
needs the same C toolchain as before and nothing new.

TLS backend is selectable: `rustls-tls` is on by default, `native-tls` is
available instead.

```bash
cargo add tamga --no-default-features --features native-tls
```

Deliberately not a `[dependencies]` snippet with a version in it. A literal
version here is a copy-paste trap that only springs once: `version = "0.2"` sat
in this README after `0.3.0` shipped, and under 0.x semantics `^0.2` cannot
resolve `0.3.0` — anyone following it was pinned to a line that would never
receive another release. `cargo add` writes whatever is current.

## Quickstart

```rust
use tamga::models::validation::ValidationCode;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ClientConfig::builder("YOUR-ACCOUNT-ID", "api.tamga.sh")
        .auth(AuthTransport::License("YOUR-LICENSE-KEY".to_string()))
        .build();

    let client = Client::new(config)?;

    let result = client.validate_by_key("YOUR-LICENSE-KEY", None).await?;

    match result.meta.code {
        ValidationCode::Valid => println!("license is valid"),
        other => println!("license is not valid: {other:?} ({})", result.meta.detail),
    }

    Ok(())
}
```

This validates the key against *any* product of the account. Add
`.product_id(YOUR_PRODUCT_ID)` to the builder to pin the client to yours — see
the [Secure integration checklist](#secure-integration-checklist).

`ClientConfig::builder` takes the account ID and the API host; `auth` is
required and `build` panics without it. `examples/validate_license.rs` is a
runnable version of the above, and `examples/verify_license_file.rs` covers
the offline path.

Activating a machine is a create-then-validate flow, because no seat limit is
checked at creation time — `Client::activate_machine` composes it. It **fails
closed**: the activation stands only if validation answers `VALID`. Any other
verdict (over limit, suspended, expired, a product or policy mismatch, a code a
future server adds) deletes the machine row it just created and returns
`TamgaError::ActivationRefused`, which carries the code and detail. If that
delete also fails the error is `TamgaError::ActivationRollbackFailed`
(`ACTIVATION_ROLLBACK_FAILED`): it carries the rejection, the delete's error
and the id of the machine left behind. The one exception is
`HEARTBEAT_NOT_STARTED`: a machine created a moment ago cannot have pinged
yet, so a policy that requires heartbeats reports it on every fresh
activation. That keeps the machine and returns `Ok` (with `meta.valid == false`
and the code intact); start the heartbeat:

```rust
use tamga::client::CreateMachineOptions;
use tamga::TamgaError;

let result = client
    .activate_machine(
        license_id,
        "machine-fingerprint",
        CreateMachineOptions::default(),
        None,  // optional validation scope
        false, // ignored: rollback is unconditional
    )
    .await;

match result {
    Ok(validated) => println!("activated: {:?}", validated.meta.code),
    Err(TamgaError::ActivationRefused(refusal)) => {
        println!("refused: {:?} ({})", refusal.code, refusal.detail);
    }
    Err(TamgaError::ActivationRollbackFailed(refusal)) => {
        println!(
            "refused ({:?}) and machine {:?} is still on the server: {:?}",
            refusal.code, refusal.machine_id, refusal.rollback_error
        );
    }
    Err(other) => return Err(other.into()),
}
```

Re-running an activation for a fingerprint the licence already knows is the
normal case, not an error case — an app reinstalls, or loses the machine id it
stored. `activate_machine` surfaces the server's `409 FINGERPRINT_TAKEN` raw;
`activate_machine_idempotent` resolves it into the existing machine instead:

```rust
let activation = client
    .activate_machine_idempotent(
        license_id,
        "machine-fingerprint",
        CreateMachineOptions::default(),
        None,
        true,
    )
    .await?;

// Same fail-closed rule as `activate_machine`. A machine it adopted is never
// deleted, because this call did not create it.
if activation.reused {
    println!("already activated; carrying on");
}
println!("outcome: {:?}", activation.validation.meta.code);
```

It only adopts a machine that is on **this** licence, and that costs nothing:
all three `machine_uniqueness_strategy` scopes raise the conflict for the
caller's own rows too, so a genuine re-activation is always found. Under
`UNIQUE_PER_POLICY` or `UNIQUE_PER_ACCOUNT` the conflicting machine can instead
belong to a *different* licence — that conflict is the anti-seat-sharing check
working, and the `409` propagates unchanged rather than handing back a machine
this licence does not own.

Entitlements can be a plain boolean grant (`kind: "flag"`) or a named,
per-license counter with its own cap (`kind: "meter"`) — check `kind` on
`EntitlementAttributes`/`LicenseEntitlementAttributes` before deciding whether
`max_value`/`current_value` mean anything for a given row. Meter usage is
tracked only for entitlements *directly* attached to the license (not merely
inherited via its policy):

```rust
use tamga::models::entitlement::EntitlementKind;

let entitlements = client.list_license_entitlements(license_id, None).await?;
for e in &entitlements {
    if e.attributes.kind == EntitlementKind::Meter {
        println!(
            "{}: {}/{:?}",
            e.attributes.code, e.attributes.current_value, e.attributes.max_value
        );
    }
}

// Bump a meter's usage by 1 (the default) and read back the fresh count.
let updated = client
    .increment_entitlement_usage(license_id, entitlement_id, None)
    .await?;
println!("now at {}", updated.attributes.current_value);

// `decrement_entitlement_usage`/`reset_entitlement_usage` are the other two
// actions in the same family — see `TamgaError::MeterLimitExceeded` for the
// `422` a caller hits once `current_value` would cross `max_value`.
```

## Machine fingerprints

A machine's fingerprint is what the server counts a seat by. There are two ways
to get one, and they are not interchangeable.

**Hardware fingerprint** (`tamga::fingerprint::hardware`, feature
`hardware-fingerprint`, on by default). The SDK reads the machine, picks **one**
identifier by a fixed order, and hashes it with your Tamga account UUID:

```rust
use tamga::client::CreateMachineOptions;

// `detect_fingerprint` namespaces by the client's account id, which must be the
// account UUID. It is blocking and takes a few milliseconds; inside an async
// runtime run it on the blocking pool.
let client_for_detect = client.clone();
let fingerprint = tokio::task::spawn_blocking(move || client_for_detect.detect_fingerprint())
    .await??;
println!("{} via {}", fingerprint.value(), fingerprint.source());

client
    .activate_machine(license_id, &fingerprint, CreateMachineOptions::default(), None, false)
    .await?;
```

**Custom fingerprint** (`tamga::fingerprint::compute`). You choose the
components yourself and pass the resulting string to `activate_machine`. Use it
where the machine has no stable hardware identity of its own: auto-scaled
fleets, CI runners and per-user licensing (for containers see "Licensing in
containers"). A hardware read inside a container sees the host's SMBIOS, or
nothing, and would give every container on a host one seat.

Either way, activation writes a descriptor to the machine's
`metadata.fingerprint` (`{"scheme": "tamga-hw-v1", "source": "...", "strength":
"..."}`, or `{"scheme": "custom"}`) so the server can tell how strong the
fingerprint is. The key `fingerprint` in your own `CreateMachineOptions::metadata`
is therefore reserved: `activate_machine` refuses it with an `Api` error coded
`FINGERPRINT_METADATA_RESERVED` before sending anything.

### Sources

| Label | Strength | Where | Readable without root (research) |
|---|---|---|---|
| `smbios-system-uuid` | `hardware` | Windows (default), Linux (pinned only) | Windows yes; Linux usually **no** (`product_uuid` is `0400`; a GitHub-hosted runner could read it, a typical unprivileged account cannot) |
| `smbios-serial` | `hardware` | Windows, macOS, Linux (pinned only) | Windows, macOS yes; Linux no |
| `platform-uuid` | `hardware` | macOS | yes |
| `boot-disk-serial` | `hardware` | Linux, Windows | yes, if the disk reports a serial (many VM disks do not) |
| `permanent-mac` | `hardware-weak` | Linux, Windows | yes |
| `os-machine-id` | `os-install` | all (opt in) | yes |

The last column is the design research (checked on a Linux VM as an unprivileged
user), not something this crate's CI proves. In particular the Windows and macOS
"yes" entries were not measured for an unprivileged account: the GitHub-hosted
Windows runner's user is an administrator, so a green CI run there does not show
that a standard user can read them. A source that cannot be read reports
`permission-denied` instead of failing silently.

Default order, the first usable source wins: Windows `smbios-system-uuid`,
`smbios-serial`, `boot-disk-serial`, `permanent-mac`; macOS `platform-uuid`,
`smbios-serial`; Linux `boot-disk-serial`, `permanent-mac`. Anything else
(WebAssembly, the BSDs) has nothing to try: detection fails with
`DetectError::NoUsableSource` whose attempts list is empty and whose
`reason()` is `not-on-this-platform`. When sources were tried and none is usable,
`NoUsableSource` lists every source tried, in order, with its reason
(`not-on-this-platform`, `permission-denied`, `missing`, `placeholder`,
`io-error`); there is no silent fallback.

`permanent-mac` is `hardware-weak` by design. On Windows a virtual Ethernet
adapter (Hyper-V, VMware, TAP) reports the same adapter type as a physical one
and **may be selected**, so a machine with such adapters can see its fingerprint
change when the adapter set does; pin a stronger source where one is available.

An unprivileged process in a VMware VM may find only a MAC address: a disk with
no serial leaves `permanent-mac`, which is `hardware-weak`. VMware's
`disk.EnableUUID=TRUE` gives the disks serials.

### Root Linux services

The Linux default never reads SMBIOS: `/sys/class/dmi/id/product_uuid` is
readable by root only, and a fingerprint that depended on who ran the process
would differ between a root run and a user run of the same program. A service
that runs as root and wants it pins it:

```rust
use tamga::fingerprint::hardware::{Detector, Source};

let fingerprint = Detector::new("0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40")?
    .sources([Source::SmbiosSystemUuid])
    .detect()?;
```

### Pin the source you first used

1. On first activation, store `fingerprint.source().label()` in your config.
2. From then on detect with the saved source. A saved label this version does not
   know (a config written by a newer SDK, or edited by hand) is not a reason to
   panic; fall back to the default order or report it:

   ```rust
   let detector = Detector::new(account_uuid)?;
   let detector = match Source::from_label(&saved) {
       Some(source) => detector.sources([source]),
       None => detector, // unknown label: default order
   };
   ```

   `detect` refuses a pin that is empty, lists a source twice, or lists
   `os-machine-id` without `allow_os_install_ids(true)` with
   `DetectError::InvalidOptions`, before reading anything: a saved
   `os-machine-id` label needs the opt-in again.

That stops a later source switch (a disk that gains a serial, say) from changing
the fingerprint. It does not weaken clone resistance: the value is re-read from
the hardware every time.

### OS-install ids are refused by default

`/etc/machine-id` and the Windows `MachineGuid` are written by the OS installer
and are **copied with a disk image**, so a cloned machine keeps the fingerprint
and the seat. `os-machine-id` is therefore only tried after
`Detector::allow_os_install_ids(true)`, and the result then reports strength
`os-install`.

### Adopting detection on an installed base

Nothing here changes a fingerprint that is already registered: the server stores
the string exactly as before and `compute` is unchanged. The one way to break an
existing activation is to start sending a **different value** for a machine that
is already activated: the server then sees a new machine, takes a second seat,
and `MACHINE_LIMIT_EXCEEDED` follows on a full licence.

1. **Existing installs keep their stored fingerprint.** Do not replace it with
   `detect()` output on upgrade. Persist the fingerprint you activated with, and
   reuse it.
2. **Use `detect()` for new activations only.**
3. **If you must migrate an installed base** (to close the cloning hole for
   machines already in the field), activate the new fingerprint first and delete
   the old machine after it succeeds, so the licence never drops to zero seats.
   This briefly needs one free seat: raise the overage allowance or release a
   seat beforehand.
4. **The SDK never rewrites or "upgrades" a fingerprint silently**, and
   `detect()` never reads a stored one. The fingerprint is always your explicit
   input.

### Reading how the server rated a fingerprint

The server records the descriptor above on the machine and rates it **itself**, from
the source label alone, so a patched client cannot talk its way up. Read it back:

```rust
use tamga::client::ListMachinesOptions;
use tamga::models::machine::FingerprintStrength;

let machine = client.get_machine(machine_id).await?;
let a = &machine.attributes;
// "tamga-hw-v1" / "custom" / None, then the source label, then the server's rating.
println!("{:?} {:?} {}", a.fingerprint_scheme, a.fingerprint_source, a.fingerprint_strength.as_str());
if a.fingerprint_below_minimum {
    // The policy asked for a stronger fingerprint than this machine has. Warn-only:
    // the machine is still activated and validates.
}

// The weak machines of one licence, whatever their policy says.
let weak = client
    .list_machines(ListMachinesOptions {
        license_id: Some(license_id),
        fingerprint_strengths: vec![
            FingerprintStrength::HardwareWeak,
            FingerprintStrength::OsInstall,
            FingerprintStrength::Custom,
            FingerprintStrength::Unreported,
        ],
        ..Default::default()
    })
    .await?;
```

`FingerprintStrength` is `Hardware`, `HardwareWeak`, `OsInstall`, `Custom` or `Unreported`,
plus `Unknown(String)` for a level a newer server adds, so such a level never makes a
machine undecodable. A policy's weakest accepted level is
`PolicyAttributes::fingerprint_min_strength` (`None` = no minimum). Machines created
before the server tracked this, and every response from an older server, read as
`Unreported` with no scheme and no source. A signed `.mach` file carries the same four
attributes when the server that issued it knew them.

### Offline caveat

A cached `.mach` file lets a cloned machine run offline until the file's `exp`,
and the server never hears of it. Give cached files a bounded `ttl`, 7 to 30
days for example.

### Privacy

Only a SHA-256 over the scheme, your account UUID, the source label and the value
leaves the machine. The same machine gets one fingerprint across all of one
vendor's products and different ones for different vendors. The raw serial or
UUID is never logged, never part of any `Debug` or error text, and never written
to disk; `Debug` of a result shows the source and strength only.

### Limits

A patched binary can send any string: this protects against casual imaging and
cloning and against integration mistakes, not against a determined attacker. A
hypervisor clone that keeps the SMBIOS UUID shares the fingerprint. Both need a
non-exportable, attestable key (TPM or Secure Enclave), which is a separate
piece of work.

Run the bundled example to see what a machine yields:

```bash
cargo run --example machine_fingerprint -- <account-uuid>
```

## Licensing in containers

A container has no usable hardware identifier: what it exposes changes on every
redeploy, or is the same in every copy of an image. Pick by whether anything
survives a redeploy.

**With persistent storage: an installation identity.** A random id, generated
once, kept where the application's data is:

```rust,ignore
use tamga::installation::InstallationIdentity;

let identity = InstallationIdentity::in_directory("/var/lib/myapp/tamga")?;
client
    .activate_machine(license_id, &identity, Default::default(), None, true)
    .await?;
// On a restart the machine already exists:
// client.find_machine_by_fingerprint(license_id, identity.fingerprint())

// every third of the heartbeat window
let beat = client.ping_heartbeat_with_sequence(machine_id, &identity).await?;
```

To keep the record in your database instead, implement
`tamga::offline::StateBackend` and use `InstallationIdentity::load_or_create`,
with a record of its own.

**The heartbeat sequence.** Each sequenced heartbeat presents the value the
previous answer returned, with a boot nonce that is random per process and never
stored. The new value is persisted before the call returns. A clone is detected
by *conflicts*: a value that was already used (`DUPLICATE`) or an older one
(`REGRESSED`), presented by a process other than the one that advanced it.
Different processes taking turns is not a conflict. The first conflict makes the
machine `SUSPECTED`, sustained conflicts make it `CONFIRMED`, and `SUSPECTED`
clears by itself after the policy's grace period without new ones. `beat.status`
says what the server made of the call. Restoring a backup can raise a conflict
too. `ping_heartbeat` without an identity behaves as before.

**What a detected clone does.** `CLONE_DETECTED` appears only on a validation
scoped to the fingerprint, under a policy with `clone_response = RESTRICT`. This
version decodes it as `ValidationCode::Unknown("CLONE_DETECTED")` (a new variant
would be a breaking change). Deleting a `CONFIRMED` machine with a licence key is
refused with `409 CLONE_STATUS_LOCKED`, and the dead-heartbeat cull does not
remove it either.

**Replicas.** Give every replica its own record (a per-replica volume, such as a
StatefulSet claim), so each is a machine of its own. Several processes may share
one identity only through shared storage with a working lock, which keeps the
sequence consistent: the backend's lock is held across each heartbeat (on a
blocking thread; a sharer of the directory form waits up to 120 s, one of a
`MemoryStateBackend` up to 10 s). That needs
a file system whose locks the sharing processes all see, or a `StateBackend`
whose `lock` really excludes them. *Copies* of a record are what gets detected.

`load_or_create` and `in_directory` block on the lock and the file; from async
code call them through `tokio::task::spawn_blocking`.

**Without persistent storage: a lease.** Use
`InstallationIdentity::load_or_create(MemoryStateBackend::new())`, so each
process start is a new identity, and a policy that requires heartbeats and
deactivates dead machines (`require_heartbeat`, `DEACTIVATE_DEAD`). The
licence's machine limit then caps how many run at once; leave room in it for
rolling deploys and call `delete_machine` on shutdown. A lease does not identify
an installation: a copy is simply another seat.

## Releases and updates

`list_releases` reads one page of releases (`page[number]`/`page[size]`,
filtered by product, channel and status) and `get_release` reads one. A licence
key sees only the releases it may reach. An artifact names its release in
`release_id`.

The update check offers **patch releases only** (`~x.y.z` of the version you
send) unless you pass a `constraint`; `>=1.0.0` widens it. `version` is plain
semver (a `v` prefix is `422 INVALID_VERSION`), and `NoUpdateOffered` (`204`)
means nothing newer is available to you. Pick the file by platform, arch and
status, never the first one in the list:

```rust,ignore
let query = UpgradeQuery {
    product_id,
    platform: "linux".to_string(),
    filetype: "tar.gz".to_string(),
    version: "1.2.0".to_string(),
    channel: None,
    constraint: Some(">=1.0.0".to_string()),
};
if let UpgradeCheck::Available(release) = client.check_for_upgrade(query).await? {
    let artifacts = client
        .list_release_artifacts(release.id, Some(100), None)
        .await?;
    let wanted = artifacts.iter().find(|a| {
        a.attributes.platform.as_deref() == Some("linux")
            && a.attributes.arch.as_deref() == Some("x86_64")
            && a.attributes.status == "UPLOADED"
    });
    if let Some(artifact) = wanted {
        client
            .download_artifact_to_path(artifact.id, None, "update.tar.gz")
            .await?;
    }
}
```

For container images, ask with `filetype` `"oci"` and, to narrow to one package,
its key. `platform` is `os[/arch[/variant]]`. The answer is a release; pull its
tag from the registry.

```rust,ignore
let query = UpgradeQuery {
    product_id,
    platform: "linux/amd64".to_string(),
    filetype: "oci".to_string(),
    version: "1.2.0".to_string(),
    channel: None,
    constraint: Some(">=1.0.0".to_string()),
};
let update = client.check_for_package_upgrade(query, "api").await?;
```

## Verified artifact downloads

```rust,ignore
client.download_artifact_to_path(artifact_id, None, "update.bin").await?;
```

The bytes are streamed to a temporary file beside the target and moved into
place only when the recorded size and the SHA-256, SHA-384 or SHA-512 checksum
match; otherwise the temporary file is removed and the call returns a typed
`ArtifactDownloadError`. An artifact with no usable checksum is not downloaded.
No credential or environment header reaches the presigned URL, which is valid
for 300 seconds by default and never longer with a licence key; vendor and
product tokens may ask for up to a week. Downloading an
artifact whose upload is not finished fails with `ARTIFACT_NOT_READY`
(`TamgaError::is_artifact_not_ready`) for vendor credentials and `404` for
everyone else.
`download_artifact_to` writes into any `std::io::Write`, which receives bytes
**before** they are verified: discard them on any error. `download_artifact`
(in memory) does not verify.

## Environments (EE)

`Client::new(config)?.with_environment("sandbox")` sends `Tamga-Environment` on
every account request. A CE server answers `402 EE_REQUIRED`.

## Live server tests

`cargo test --test live_installation -- --ignored` activates a machine with an
installation identity, sends two sequenced heartbeats and deactivates it. It
needs a running server, is ignored in a plain `cargo test`, and fails unless all
of `TAMGA_TEST_URL`, `TAMGA_TEST_ACCOUNT` and `TAMGA_TEST_LICENSE_KEY` (a licence
with a free machine seat) are set.

The licence's policy must allow licence-key authentication
(`authentication_strategy` `LICENSE` or `MIXED`); the server's default, `TOKEN`,
answers `401 LICENSE_NOT_ALLOWED`.

## Secure integration checklist

One account has **one** signing key set, shared by every product on it. A
licence file for your other product therefore carries a perfectly valid
signature in this one. Getting a licensing integration right means asking the
questions the signature cannot answer. The minimal correct setup
(`examples/secure_integration.rs` is the runnable version of this snippet):

```rust
use tamga::checkout::key_set::SigningKeySet;
use tamga::checkout::options::LicenseVerifyOptions;
use tamga::checkout::pair::verify_license_and_machine;
use tamga::response_signature::ResponseSigning;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};

// 1. Keys compiled into the build: the current key and every retired one.
let keys = SigningKeySet::from_public_keys([CURRENT_KEY_B64])?
    .with_retired_public_keys([RETIRED_KEY_B64])?;

// 3 + 4. A product-pinned client that requires signed validation replies.
let client = Client::new(
    ClientConfig::builder(account_id, "api.tamga.sh")
        .auth(AuthTransport::License(license_key.clone()))
        .product_id(PRODUCT_ID)
        .response_signing(ResponseSigning::new(keys.clone(), true))
        .build(),
)?;
let online = client.validate_by_key(&license_key, None).await?;

// 2 + 5. Licence and machine file verified together, offline.
let options = LicenseVerifyOptions {
    expected_product_id: Some(PRODUCT_ID),
    require_encrypted: true,
    require_expiry: true,
    required_entitlements: Some(vec!["pro".to_string()]),
    ..Default::default()
};
let pair = verify_license_and_machine(&lic_pem, &mach_pem, &license_key, &fingerprint, &keys, &options)?;
```

1. **Embed the public keys; never fetch them at runtime.** See the trust
   anchor rule below. `GET /signing-keys` needs `account.read`, which a licence
   key does not have, so an embedded client cannot call it anyway.
2. **Verify through `verify_license_and_machine`** with `expected_product_id`,
   `require_encrypted = true` and a trusted clock (use the `_at` variant and
   pass a server-derived time rather than the local clock a user can wind
   back). It also proves the machine file belongs to *that* licence, policy
   and fingerprint — two files that each verify on their own prove neither.
   Set `require_expiry = true` as well, unless the application deliberately
   supports perpetual licences offline: a licence with no expiry checked out
   without a `ttl` produces a file that never expires, on purpose, so that a
   site that cannot reach Tamga keeps its licence for its whole term. Pass a
   `ttl` at checkout, and `require_expiry`, when you want a bounded offline
   period. A file's `exp` never outlives the licence's own expiry, and
   `enforce_license_state` (on by default) checks the licence's signed
   `expiry` and `suspended` independently, including on files from a server
   that does not cap `exp`.
3. **Pin the client to your product** with `ClientConfig::product_id` (or pass
   `scope.product`). The scope is sent to the server *and* checked against the
   reply, so a licence of another product — or a reply that omits
   `product_id` — comes back `valid = false` with `PRODUCT_SCOPE_MISMATCH`
   even from a server that ignores the scope (`POLICY_SCOPE_MISMATCH` for
   `scope.policy`). `Client::quick_validate` cannot carry a scope and its flat
   reply has no licence, so it is never product-bound: a client with a pin or
   any scope must use `validate_by_id` (or `validate_by_key`).
4. **Require signed validation replies** with `ResponseSigning { key_set,
   require: true }`. A signed `2xx` reply is a body envelope,
   `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`;
   the client verifies it with the key its `keyid` names (no other key of the
   set is tried) and hands you the original body it carries, never the
   unverified one. Without `require`, anyone who can rewrite the body can
   downgrade the check away. The signature also covers the request body the
   client sent, so a relay that strips `scope.fingerprint` or
   `scope.entitlements` from a validate request cannot pass the server's
   signed `VALID` on. `require` applies to `2xx` replies; a reply that claims to
   be signed (it has `meta.signed`) is always verified, and a non-2xx reply is
   an ordinary error.
5. **Gate features only on what is signed**: `LicenseAttributes::entitlements`
   and `metadata` from a verified file (`required_entitlements` does this).
   Entitlements under `included` are unsigned. An absent list is
   `ENTITLEMENTS_UNAVAILABLE`, never "none required".
6. **Offline proofs** (`v3.`): use a fresh verifier nonce in `dataset` and a
   `max_age`:

```rust
use tamga::proof_v3::{verify_offline_proof_v3, ExpectedProofV3, MaxAge};

// Vendor side: client.generate_offline_proofs(machine_id, Some(json!({"nonce": nonce})))
let verified = verify_offline_proof_v3(
    &proof,
    &keys,
    &ExpectedProofV3 {
        account_id,
        machine_id,
        fingerprint,
        license_id: Some(license_id),
        product_id: Some(PRODUCT_ID),
        dataset: Some(serde_json::json!({ "nonce": nonce })),
    },
    MaxAge::Seconds(24 * 3600), // "unlimited" is `MaxAge::Unlimited`, written out
    trusted_now_unix,
)?;
```

   `v3.` is the only proof format; any other prefix is
   `ProofError::MalformedProof`, never verified.

**Trust anchor rule.** A key set fetched at runtime is only trustworthy in a
backend the vendor controls. An application installed on a customer's machine
or site must verify only against keys compiled into its build, and must never
merge fetched keys into that set: a rogue host, a TLS-intercepting proxy or an
edited config could then inject the attacker's own key and sign any licence.
Rotation is handled by shipping the new public key in a release *before*
rotating, and by keeping retired keys in the set. `Client::signing_key_set` and
`Client::list_signing_keys` are for vendor tooling and backends.

Retired keys verify licence files, machine files and offline proofs, which may
predate a rotation. A signed validation reply is live and always signed by the
active key, so `ResponseSigning` never accepts one signed by a key marked
retired. A pinned key is live unless you add it with `with_retired_public_keys`;
a fetched key is live only when its `status` is exactly `"active"` and it has
no `retired` time, so an unknown or missing status is never live.

## Auth transports

`AuthTransport` covers four of the server's five accepted transports
(`src/transport.rs`). `Cookie: Tamga-Session=<uuid>` is deliberately not
implemented — it is browser/portal-only and needs a matching `Origin` header.

```rust
use tamga::transport::{AuthTransport, BasicAuth};

// Authorization: License <key> — primary transport for embedded/client apps.
let license = AuthTransport::License("XXXX-XXXX-XXXX-XXXX".to_string());

// Authorization: Bearer <token> — default for server-side and CI callers.
let bearer = AuthTransport::Bearer("tok-...".to_string());

// Authorization: Basic <base64>, in three sub-forms.
let basic = AuthTransport::Basic(BasicAuth::Token("tok-...".to_string()));
let basic_email = AuthTransport::Basic(BasicAuth::EmailPassword {
    email: "user@example.com".to_string(),
    password: "...".to_string(),
});
let basic_license = AuthTransport::Basic(BasicAuth::LicenseKey("XXXX-XXXX".to_string()));

// ?token=<token> — for callers that cannot set a header.
let query = AuthTransport::Query("tok-...".to_string());
```

Every request also carries a sanitized `Tamga-Version` header
(`src/transport.rs::sanitize_version`), and the validate methods take an
optional `otp` argument that becomes `Tamga-OTP` for 2FA-enabled accounts.

`AuthTransport::License` has a server-side precondition: the licence's policy
must set `authentication_strategy` to `LICENSE` or `MIXED`. That column
defaults to `'TOKEN'`, under which a licence key is not an accepted credential
at all and every request is refused with `401 LICENSE_NOT_ALLOWED`. It is a
provisioning step, not something to retry — classify it with
`TamgaError::license_auth_failure()`.

## Offline verification

Check out a signed `.lic` (or `.mach`) file once, compile your account's public
key into the application, and every later verification runs with **no network
access at all**. Start from the [Secure integration
checklist](#secure-integration-checklist); this section is the detail behind it.

```rust
use tamga::checkout::key_set::SigningKeySet;
use tamga::checkout::license_file::verify_license_file_with_key_set_options;
use tamga::checkout::options::LicenseVerifyOptions;

// Compiled into the build; `pem` came from `client.check_out_license(..)`.
let keys = SigningKeySet::from_public_keys([ACCOUNT_ML_DSA_PUBKEY_B64])?;
let options = LicenseVerifyOptions {
    expected_product_id: Some(PRODUCT_ID),
    require_encrypted: true,
    ..Default::default()
};

let verified = verify_license_file_with_key_set_options(&pem, &keys, Some(license_key), &options)?;
println!(
    "license {} verified offline; exp={:?} jti={}",
    verified.license.id, verified.claims.exp, verified.claims.jti
);
```

The checks run in this order: signature, encryption requirement,
decrypt/decode, payload shape, licence-key compare, **product and policy**,
`iat`/`exp`, licence state, entitlements. Nothing up to and including the
product and policy check exposes the licence or its claims, so an expired or
suspended file of another product is `PRODUCT_MISMATCH` and never reaches a
grace-period handler. `required_entitlements` is exact, case-sensitive byte
equality on the signed codes (the online server matches case-insensitively;
do not rely on that offline).

Always on, whatever options you pass: a plain `.lic` is compared with the
licence key you hold (`LICENSE_KEY_MISMATCH`), a plain `.mach` with the
fingerprint you hold (`FINGERPRINT_MISMATCH`), a file issued more than 60 s in
the future is refused (`FILE_NOT_YET_VALID`, the clock-rollback signal), the
signed `product_id`/`policy_id` must be present, and the licence's own
`suspended`/`expiry` are enforced (`LICENSE_SUSPENDED` / `LICENSE_EXPIRED`,
switch off with `enforce_license_state = false`). The two state errors carry
the verified file, so an application with a grace period can catch them and
keep reading the signed limits. Every verified file also exposes the complete
signed payload as `raw`, so a field the server starts signing is never lost.

`verify_license_file` and `verify_license_file_with_claims` remain, with the
default options and a single embedded key; `*_at` variants take the current
time from the caller — pass a server-derived timestamp rather than a local
clock a user can wind back. These run the always-on checks too.

**Machine files issued before 2026-09-06 are refused.** `license_id` and
`policy_id` are required on every verified `.mach`, at every entry point
(stand-alone, with-claims, key-set, `verify_license_and_machine`): the server has
signed both since 2026-09-06, and an absent, null or non-uuid id is a payload
error (`CheckoutError::InvalidJson`), never a pass. A cached file from before
that date has to be checked out again.

Machine files verify the same way through
`tamga::checkout::machine_file::verify_machine_file`, with two differences:
decrypting one needs both the licence key **and** the machine fingerprint, and
an encrypted `.mach` file's `enc` is
`"<nonce_b64>.<cipher_b64>"` — two separately base64-encoded halves, where the
`.lic` form is a single blob. `verify_machine_file_with_claims` and
`verify_machine_file_at` mirror their licence-file counterparts, including the
server-timestamp escape hatch. Proving a `.mach` belongs to a licence needs
`verify_license_and_machine` (see the checklist).

Machine proofs are `"v3.<payload>.<signature>"` (`tamga::proof_v3`): signed,
time-stamped, and bound to a licence and product.

### Surviving a signing-key rotation

Verifying against one embedded key stops accepting genuine files the day the
account rotates its signing key: a file signed before the rotation fails
against the new key.

Verify through a key set holding the current key and the retired ones instead.
`tamga::crypto::ml_dsa::key_id` (SHA-384 over the SPKI DER, first eight bytes,
lower-case hex) computes the `kid` of any public key you hold:

```rust
use tamga::checkout::key_set::SigningKeySet;
use tamga::checkout::license_file::verify_license_file_with_key_set;
use tamga::error::CheckoutError;

// Keys compiled into the build: the current one and every retired one.
let keys = SigningKeySet::from_public_keys([CURRENT_KEY_B64])?
    .with_retired_public_keys([RETIRED_KEY_B64])?;

match verify_license_file_with_key_set(&pem, &keys, Some(license_key)) {
    Ok(verified) => { /* authentic and in date */ }
    Err(CheckoutError::VerificationFailed { trusted_kids }) => {
        // No key this build carries signed the file: a forgery, or a key the
        // account rotated to after this release. Log `trusted_kids` and refuse
        // the file; if genuine files fail after a rotation, ship a release
        // that carries the new public key. Do not fetch keys to repair it.
    }
    Err(e) => { /* tampered, expired, or malformed — refuse it */ }
}
```

Every key in the set is tried against the signature before a byte of the file
is decoded, and a file none of them verifies is never opened: the error names
the set's own `kid`s, never anything the file claims. Once a signature has
verified, `DecryptionFailed` can only mean the wrong licence key.

**Trust anchor.** A key set fetched at runtime is only trustworthy in a backend
the vendor controls. An application installed on a customer's machine or site
must verify only against keys compiled into its build, and must never merge
fetched keys into that set — a rogue host, a TLS-intercepting proxy or an
edited config could then inject the attacker's own key and sign any licence.
Rotation is handled by shipping the new public key in a release *before*
rotating, and by keeping retired keys in the set. Fetching the set
(`Client::signing_key_set`) and fetching it again after a rotation are fine in
a vendor backend, and nowhere else. A raw licence key cannot call
`GET /signing-keys` in any case: it needs `account.read`.

### Signatures and context strings

Every signature is ML-DSA-87 (FIPS 204, pure, hedged) under the account key,
and every format has its own FIPS 204 context string. The verifier you call
fixes the context; it is never read from the input:

| Format | Verifier | Context string |
|---|---|---|
| licence file (`.lic`) | `checkout::license_file::verify_*` | `tamga/license-file/v1` |
| machine file (`.mach`) | `checkout::machine_file::verify_*` | `tamga/machine-file/v1` |
| offline proof `v3.` | `proof_v3::verify_offline_proof_v3` | `tamga/offline-proof/v3` |
| signed validation reply | `response_signature` / `ResponseSigning` | `tamga/validation-response/v1` |

A file's `BEGIN` label must name the kind of the verifier it is handed to
(`MalformedPem` otherwise), and a genuine machine file relabelled as a licence
file still fails, because the licence-file context does not verify a
machine-file signature. The `alg` field is not signed, so it is pinned: only
`base64+ml-dsa-87` and `aes-256-gcm+ml-dsa-87` are accepted.

### Upgrading from 0.8 (Ed25519 / ECDSA / RSA)

The Tamga API's ML-DSA-87 release made ML-DSA-87 the only asymmetric
signature, and this SDK dropped every other algorithm with it (the
`ed25519-dalek` and `aws-lc-rs` dependencies and `crypto::ed25519`,
`crypto::rsa`, `proof` and `proof_v2` are gone). An unreleased ECDSA P-384
draft of this change was superseded before it shipped.

- **Server.** Upgrade the server first: an older server signs nothing this
  release can verify.
- **Keys.** `verify_*` functions take a `tamga::crypto::ml_dsa::PublicKey`,
  built with `PublicKey::from_base64` from the 2614-byte SPKI DER the
  `signing-keys` route publishes (`algorithm: "ml_dsa_87"`). An Ed25519, ECDSA
  or RSA key, or another ML-DSA parameter set, is rejected when you build it.
  `SigningKeySet::find` returns that `PublicKey`. The account attribute is
  `mlDsa87PublicKey`.
- **Files.** `alg` must be exactly `base64+ml-dsa-87` or
  `aes-256-gcm+ml-dsa-87`, for licence and machine files alike. There is no
  `+v2` marker and no per-licence `scheme` argument any more. Any other `alg`
  is `CheckoutError::UnsupportedAlgorithm`.
- **Proofs.** Only `v3.` proofs verify (`proof_v3::verify_offline_proof_v3`);
  `generate_offline_proof` returns that proof, and `OfflineProofs` no longer
  has a `proof_v2` field.
- **Signed replies.** The request header is
  `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="…"`, and the
  signature travels in the reply body (`meta.signed`), not in headers.
  `verify_response_signature` takes the envelope body and returns
  `VerifiedResponse { body, created, kid }`, whose `body` is the original
  reply; `SignatureHeaders` is gone and `is_signed_envelope` tells a signed
  reply from an unsigned one.
- **Scheme.** `LicenseScheme` has one variant, `MlDsa87Sign`
  (`ML_DSA_87_SIGN`). An unset scheme means the same; use
  `LicenseScheme::resolve`. An unrecognised string is an unknown scheme.
- **Verification is strict.** The signature must be exactly 4627 bytes, the
  key a 2614-byte ML-DSA-87 SPKI with the fixed prefix, and the `alg` is
  matched exactly before the signature is checked.
- **Key sets.** `CheckoutError::UnknownSigningKey` is gone. A file no key in
  the set verifies is `CheckoutError::VerificationFailed { trusted_kids }`
  (a proof: `ProofError::VerificationFailed { trusted_kids }`), whatever `kid`
  it claims, because the unverified file is no longer decoded or decrypted to
  read one. `SigningKeySet::from_resources` computes each `kid` itself and
  skips a row whose `id` differs. Add retired keys with
  `with_retired_public_keys`: they verify files and proofs, never a signed
  validation reply. `ResponseSigning::with_nonce_source_for_test` is removed.

Nothing signed by an older server verifies, whatever its `alg`. Check out
fresh files, and generate fresh proofs, after the server upgrade.

## Offline activation

A device that never reaches the Internet gets its licence from one small request
and one signed bundle, carried by the customer. The device shows a QR code or
writes a `.req` file; the customer opens your console's offline activation page
on any connected phone or computer, types the licence key and downloads a
`.tamga` bundle; the bundle goes back to the device by USB. The same exchange
renews an expiring bundle and hands the seat back. The module (`tamga::offline`)
does no networking and does not draw QR codes: it returns the URL string.

```rust
use tamga::checkout::key_set::SigningKeySet;
use tamga::offline::{
    MachineInfo, OfflineActivator, OfflineConfig, OfflineError, OfflineStatus, RequestKind,
};

// The account's public key, compiled into the build: never fetched at runtime.
let keys = SigningKeySet::from_public_keys([ACCOUNT_ML_DSA_PUBKEY_B64])?;
let activator = OfflineActivator::new(
    OfflineConfig::new(ACCOUNT_ID, PRODUCT_ID, license_key, fingerprint, keys)
        .page_base_url("https://console.example.com"),
)?;

// At every start of the application. A state file that cannot be read
// (`StateTampered`: corrupted, written for another key, or not a regular file)
// is not fatal: an activation request starts over from an empty record, which
// forgets the rollback mark and any receipt still to be handed in (see
// `create_request`). A directory or link at that path is never deleted: remove
// it by hand when the backend says so.
let status = match activator.status() {
    Ok(status) => status,
    Err(OfflineError::StateTampered) => OfflineStatus::None,
    Err(other) => return Err(other.into()),
};
match status {
    OfflineStatus::Installed { .. } => match activator.verify_installed() {
        Ok(verified) => { /* run: verified.license / verified.machine are checked */ }
        // The system clock is behind the highest time this device has seen.
        // Importing a fresh renewal is the way out: it carries the real time.
        Err(OfflineError::ClockRollback { .. }) => { /* your policy */ }
        // The record stopped authenticating since `status()` looked at it:
        // the same recovery, an activation request from an empty record.
        Err(OfflineError::StateTampered) => {
            let request = activator.create_request(RequestKind::Activate, MachineInfo::default())?;
            /* show request.url / request.file_bytes to the customer */
        }
        // `OFFLINE_BUNDLE_REVOKED`: the installed bundle was handed back.
        Err(OfflineError::BundleRevoked) => { /* your policy */ }
        Err(other) => return Err(other.into()),
    },
    // A request is already out: show the same one again, never a new one per
    // start, or the bundle the customer is fetching would no longer match.
    OfflineStatus::Pending(_) => {
        // `None` only if it expired between the two calls: ask for a new one.
        let request = match activator.pending_request()? {
            Some(request) => request,
            None => activator.create_request(RequestKind::Activate, MachineInfo::default())?,
        };
        // Show `request.url` as a QR code, or save `request.file_bytes` as `request.file_name`.
    }
    _ => {
        let request = activator.create_request(RequestKind::Activate, MachineInfo::default())?;
    }
}

// Later, with the bundle the page returned:
let verified = activator.import_bundle(&std::fs::read_to_string("licence.tamga")?)?;
```

A request made while the clock ran more than five minutes ahead is not live
once the clock is right (it is replaced, not matched). `create_request` is idempotent: while a request of that kind is waiting for its
bundle, the same request comes back (and `discard_pending()` drops it). A request
expires after 30 days. `create_request(RequestKind::Renew, ..)` asks for a fresh
bundle before the installed one expires, and `create_deactivation_receipt()`
hands the seat back: it disables the licence on the device first, then returns
the request to carry to the page. Receipts are kept in a list (at most 16, then
`OFFLINE_RECEIPT_LIMIT`), shown again with `pending_receipts()` and removed with
`clear_deactivation_receipt(jti)` once the page accepted them, or once the server
has answered them for good (see the recovery table below); one shown again
after seven days is made again with a fresh nonce and time, because the server
refuses requests older than 30 days; `created` says when. A new activation
request never overwrites a receipt. Importing an `activate` or `renew` bundle
removes every outstanding receipt for that bundle's machine id, in the same
locked write: the device is no longer handed back, so such a receipt must not
be submitted. Receipts of other machine ids stay. While a bundle is installed, a new activation
is refused (`OFFLINE_ALREADY_INSTALLED`): renew it, or deactivate it first. The methods are synchronous and hold a lock across
file I/O: from async code use `spawn_blocking`. `verify_installed()` is not cached:
each call authenticates the state, verifies the envelope and both files' ML-DSA-87
signatures and decrypts both files, which takes a few milliseconds (hardware-dependent) and is cheap enough for a start-up check, so
keep the result instead of calling it per operation. `examples/offline_activation.rs`
runs the whole exchange; it reads the licence key from the environment or
standard input, and so should you, never from a command-line argument.

**Errors and recovery.** `OfflineError::code()` gives the cross-SDK name. The
first three rows are what the server or the page answers; the others are raised
here.

| Name | What it means | What to do |
|---|---|---|
| `OFFLINE_REQUEST_EXPIRED` | The server refused a request older than 30 days. | `discard_pending()`, then `create_request` again. |
| `OFFLINE_REPLAY_EXPIRED` | The request was already answered, but the bundle issued for it has expired (also: an import fails because the bundle has already expired). | `discard_pending()`, then create a new request. A replay of the old one can never succeed. |
| `TRANSFER_LIMIT_EXCEEDED` | `max_transfers_per_year` is reached. Besides an offline `deactivate`, an online `Client::delete_machine` made with a licence key can answer it (`422`, `TamgaError::Api` with that code). Never swallow it: the seat was not given back. | Ask the vendor to free the seat, or raise the limit. Vendor credentials are never refused. |
| `FILE_NOT_YET_VALID` | The device clock is more than 60 s behind real time, so a freshly issued bundle looks like it comes from the future. | Correct the device clock and import the bundle again. A replay of the request returns the same bundle. |
| `OFFLINE_REQUEST_TOO_LARGE` | SDK-only name: the built request is longer than 1536 bytes. It is not the server's `OFFLINE_REQUEST_INVALID`. | Shorten the machine name, hostname or platform; nothing was stored. |
| `OFFLINE_RECEIPT_LIMIT` | 16 deactivation receipts are outstanding. | Clear the dead ones, see below. |

A receipt the server answers with `404` (the seat is already gone) or with any
other non-retryable `4xx` can never succeed. Clear it with
`clear_deactivation_receipt(jti)`, the same call as after an accepted one; it
works whatever the server said. An uncleared receipt counts toward the 16-receipt
cap (`OFFLINE_RECEIPT_LIMIT`), and the bundle it handed back stays revoked either
way.

**How a bundle is checked.** The signature (ML-DSA-87, context
`tamga/offline-bundle/v1`) is verified against the keys compiled into your build
before a byte of the bundle is decoded; a forgery and a bundle signed by an
unknown key are the same single `OFFLINE_BUNDLE_INVALID`. Importing accepts only
keys whose status is `active`; an installed bundle keeps verifying against every
key in the set, so rotating a key in a later release does not brick it. The bundle then has to
answer the request that is pending on this device (nonce and digest, compared in
constant time) and carries an ordinary encrypted `.lic` and `.mach`, which go
through the same pair verifier as online-checked-out files, for your product and
this machine's fingerprint. Account and fingerprint must match the
configuration, and the payload must keep the server's shape rules (a
non-negative `iat`, an `exp` after it, a canonical request nonce and a
lower-case hex digest), or it is the same single error. Errors carry the cross-SDK names through `OfflineError::code()`.

**Trusted time.** Offline, the system clock is the attacker's. The activator
keeps a sealed local state (AES-256-GCM under a key derived from the licence key
and the fingerprint, written atomically, mode `0600`) with a high-water mark:
the trusted time is `max(system clock, high-water mark)`, and a system clock more
than `rollback_tolerance_secs` (60 to 3600, default 300) behind it is
`CLOCK_ROLLBACK`. Winding the clock back no longer extends a licence; moving it
forward is allowed. The default state directory is `$XDG_DATA_HOME/tamga/...` on
Linux, `~/Library/Application Support/tamga/...` on macOS and
`%LOCALAPPDATA%\tamga\...` on Windows; on iOS and Android pass your own backend.
The file in that directory is named `offline-state-rust-v1.bin` (with a sibling
`.lock`), so another Tamga SDK on the same host for the same account and product
keeps its own file instead of misreading this one as `STATE_TAMPERED`.
To keep the state in an OS keychain, implement `StateBackend` (two methods,
`load` and `store`; `store` must be atomic) and pass it with `state_backend`.

**What it does not stop.** Plainly: the sealed state stops third parties and
casual edits. It does **not** stop the licence holder. They hold the licence key
and the fingerprint, so they can derive the sealing key and forge the record:
replay an old bundle, undo a local deactivation, lower the high-water mark, until
the bundle's own expiry. The real bounds are server-side: the policy's
`offline_ttl` and the transfer limit (`max_transfers_per_year`). A keychain- or
TPM-backed `StateBackend` raises the bar for a casual attacker, not for the
holder. **If you need a hard bound, set `offline_ttl`.**

Also:

- Restoring an older copy of the whole state file brings back an older
  high-water mark (the same forgery, no key needed).
- A device cannot prove it deleted its copy after a deactivation: the seat is
  returned on the server.
- A weak fingerprint (`OS_INSTALL`) on a cloned image lets the clone decrypt the
  same bundle; use hardware fingerprints and a bounded `offline_ttl`.
- Every state update is a read-modify-write under an exclusive advisory lock
  (`StateBackend::lock`; the file backend takes `flock` / `LockFileEx` on a
  sibling `.lock` file), so two processes of one application serialise instead
  of overwriting each other. A lock another process holds is waited for up to
  10 s, then it is a backend error; a file system that cannot lock fails
  closed; a read never takes the lock or creates the directory.
  `StateBackend::lock` is a required method: a backend shared between
  processes (or between activators) must return a real lock, and one used by a
  single activator says so with `StateGuard::none()`, which gives **no**
  exclusion. The guard is not `Send`: never hold one across an `.await`.
- `verify_installed` only raises the high-water mark on a freshly re-loaded
  record, reports success only if that record still holds the same, not
  handed-back bundle (or verifies the renewal that replaced it), and every read
  refuses an installed bundle whose id is in the handed-back list
  (`OFFLINE_BUNDLE_REVOKED`).
- The installed bundle is stored in canonical armour (the signed `enc` and
  `sig` only), never the imported text, so unsigned padding cannot grow the
  record. A symbolic link at the state path is `STATE_TAMPERED` on load and is
  replaced (never followed) by the next store, which is what makes the recovery
  below work; a directory, FIFO or device there is refused and never deleted.
  The state directory is made absolute when the backend is built.
- A failing state write fails the call (`verify_installed` included) rather than
  continuing with weaker rollback protection.
- A state file that no longer authenticates is `STATE_TAMPERED`. Authentication
  also fails when the licence key or fingerprint in the configuration is wrong
  (a mis-set key looks exactly like damage), so check the configuration before
  you let the recovery below run. The only way
  out short of deleting it is an `Activate` request, which starts from an empty
  record: that drops the high-water mark, the handed-back bundle ids and any
  outstanding deactivation receipt (free that seat in the console instead).
- `verify_installed` caches nothing: each call re-verifies the signatures and
  decrypts both files. Call it at start, keep the result.

For your own tests, `tamga::testing::build_offline_bundle` (feature `testing`)
builds a bundle that answers a request, signed with a throwaway key.

## Testing your integration

Every Tamga signature is ML-DSA-87 under a FIPS 204 context string, so a test
can no longer sign its own licence file with a few lines of crypto. The
`testing` cargo feature adds `tamga::testing`: a throwaway ML-DSA-87 key and
builders for licence files, machine files, offline proofs and signed validation
replies in the exact server format, accepted by this crate's public verifiers.

```bash
cargo add tamga --dev --features testing
```

```rust
use tamga::checkout::key_set::SigningKeySet;
use tamga::checkout::license_file::verify_license_file_with_key_set_at;
use tamga::testing::{encrypted_license_file, LicensePayload, TestKey};

const NOW: i64 = 1_800_000_000;

let key = TestKey::generate(); // or `TestKey::from_seed(&[7; 32])` for a fixed fixture
let mut payload = LicensePayload::issued_at(NOW);
payload.entitlements = vec!["enterprise".to_string()];
let pem = encrypted_license_file(&key, &payload);

// Pin the test key where your application would pin the account key.
let keys = SigningKeySet::from_public_keys([key.public_b64()])?;
let verified = verify_license_file_with_key_set_at(&pem, &keys, Some(&payload.key), NOW)?;
assert_eq!(verified.license.id, payload.id);
```

What is there: `license_file` / `encrypted_license_file`, `machine_file` /
`encrypted_machine_file`, `offline_proof_v3`, `signed_validation_response` (with
`validation_body`), `key_set` / `signing_keys_document` for a current key plus
retired ones, and `_from_json` twins that sign any raw payload as given. The
payload structs (`LicensePayload`, `MachinePayload`, `ProofPayload`,
`SignedResponse`) start valid and have public fields; `attributes` and
`claims.extra` override anything without a field of its own. For a negative
test, `TestKey::sign_with_context_bytes` signs under any context string.

**Test-only.** A `TestKey` is a signing key nobody protects: never embed the
public key of a test key in a shipped build and never use one with real data.
Enable the feature in `[dev-dependencies]` only; it is off by default, additive,
and a build without it contains none of this code. The production verifiers are
unchanged, and signatures are randomised, so assert on what a verifier returns,
never on the bytes of a signature.

## Security notes

- **License-file keys are HKDF-SHA256 derived.** `salt =
  "tamga:license-file-key-v1"`, `ikm = <license key>`, `info =
  "license-file"` (`src/crypto/hkdf.rs::derive_license_file_key`). Machine
  files use `salt = "tamga:machine-file-key-v1"`, `ikm = <license key>`,
  `info = <fingerprint>` (`src/crypto/hkdf.rs::derive_machine_file_key`). The
  distinct salts mean one licence key never yields the same AES key for both
  formats. The pre-v2 zero-pad/truncate transform was **deleted, not
  deprecated** — no caller can opt back into it.
- **Derived keys are wiped on drop.** Both derivation functions return
  `Zeroizing<[u8; 32]>` (`src/crypto/hkdf.rs`), so key material does not sit
  in freed-but-unzeroed memory.
- **Signed expiry is enforced, with a 60-second skew tolerance.**
  `CLOCK_SKEW_TOLERANCE_SECS` in
  `src/checkout/license_file.rs::verify_license_file_at` covers ordinary NTP
  drift and nothing more — the clock belongs to the attacker, so a generous
  allowance would just extend every expired file. `.mach` files enforce the
  same `meta.exp` against the same constant, and report the same
  `CheckoutError::Expired`, so a caller can tell "expired, fetch a fresh one"
  from "forged or corrupt" on either format. A file with no `exp` — a perpetual
  licence checked out without a `ttl` — genuinely never expires; that is the
  server's design, not a missing check. Set `require_expiry` to refuse such a
  file. Pass a server-derived timestamp to
  `verify_license_file_at`/`verify_machine_file_at` rather than trusting a
  local clock a user can wind back.
- **The signature covers the base64 string, not the decoded bytes.** The
  ML-DSA-87 signature is verified over the ASCII/UTF-8 bytes of the `enc`
  field's base64 *string* (`src/checkout/license_file.rs` passes
  `cert.enc.as_bytes()` to `src/crypto/ml_dsa.rs::verify`). This replicates
  the server's signing behaviour exactly; verifying against decoded bytes
  rejects every genuine file.
- **There is nothing for an attacker to select.** The verifier is pinned to
  ML-DSA-87 and to the context string of the function called; the
  self-declared `alg` only chooses between the plain and the encrypted `enc`
  layout, and it is compared exactly, so there is no algorithm-confusion
  surface (`src/checkout/machine_file.rs::parse_alg`). The context string is
  passed to aws-lc as FIPS 204 encodes it (`src/crypto/ml_dsa.rs`), never
  emulated by prepending bytes to the message.
- **`429` is handled, with capped and jittered backoff.** `Retry-After` is
  parsed as delta-seconds (`src/client.rs::Client::parse_retry_after`) and
  clamped to 60 seconds so a hostile or misconfigured proxy cannot park the
  caller (`src/client.rs::Client::retry_delay`); without it the client falls
  back to exponential backoff plus jitter
  (`src/transport.rs::jitter_millis`). The server also sets
  `x-ratelimit-limit`, `x-ratelimit-remaining`, `x-ratelimit-reset` and
  `x-ratelimit-window` on every response it rate-limits
  (`tamga-api/src/shared/rate_limit/middleware.rs:140-143`); they are parsed
  into `transport::RateLimitInfo` and reachable on the `response_info` field
  of `TamgaError::RateLimited`. `reset` is an **absolute Unix timestamp**, not
  a delay — use `RateLimitInfo::seconds_until_reset`. All-`None` means the
  response carried no budget information, never that the budget is unlimited. Auto-retry is scoped to every `GET`
  plus seven safe `POST` actions — `validate`, `validate-key`, `check-in`,
  `check-out`, `ping`, `ping-heartbeat`, `reset-heartbeat` — and creates are
  deliberately excluded, since repeating `POST /machines` risks burning a
  second seat (`src/client.rs::Client::is_retryable`). Every request the
  client sends goes through that wrapper, the raw-PEM checkout helpers
  included. Set
  `ClientConfigBuilder::max_retries(0)` to handle it yourself; the exhausted
  case surfaces as `TamgaError::RateLimited { retry_after }`.
- **Verification errors are deliberately coarse.** "Wrong key" and "tampered
  ciphertext" both surface as `CryptoError::DecryptionFailed`
  (`src/error.rs::CryptoError`) — a finer-grained error would be an oracle.
- **The `rsa` crate is banned** in `deny.toml` (RUSTSEC-2023-0071, the Marvin
  timing attack, is unpatched), so it cannot arrive through another
  dependency.

## Known gaps

- Only 18 of the 23 `ValidationCode` variants are reachable server-side today;
  all 23 are modelled, with an `Unknown(String)` fallback for future additions
  (`src/models/validation.rs`). `TOO_MANY_USES` was removed by the
  entitlement-metering migration — the global `licenses.uses`/`max_uses`
  counter it reported on no longer exists; see the per-entitlement meters
  (`kind`/`max_value`/`current_value`) documented above.
- `ScopeObject`'s `version` and `checksum` fields are **refused** by the
  server: setting either fails the whole validate call with
  `422 SCOPE_NOT_SUPPORTED` before any check runs, so the SDK never sends
  them. Both carry `#[deprecated]`, so setting one is a compiler warning
  rather than a constraint you silently lose. The other six — including
  `entitlements` and `fingerprint` — are genuinely enforced
  (`src/models/validation.rs`).
- `GET /licenses/{id}/entitlements` accepts `page[after]` and ignores it. The
  listing is a union of direct and policy-inherited rows, so there is no
  cursor; `limit` (default 25, max 100) is the only bound, and a licence with
  more than 100 effective entitlements cannot be fully enumerated through that
  route. Never loop on it (`src/client.rs::Client::list_entitlements`).
- Auth **is** enforced server-side. A missing or unrecognized credential is
  `401 UNAUTHORIZED`, a valid-but-insufficient one `403 FORBIDDEN`
  (`src/error.rs`). Authenticating with a licence key also requires the
  licence's policy to set `authentication_strategy` to `LICENSE` or `MIXED`;
  the column defaults to `'TOKEN'`, under which every licence-key request is
  refused with `401 LICENSE_NOT_ALLOWED` — a provisioning precondition, not
  something to retry (`TamgaError::license_auth_failure`).
- `Client::reset_heartbeat` and `Client::generate_offline_proof` are role-gated
  and answer `403` for **every** licence-key caller; they need an
  admin/developer/product/environment credential (`src/client.rs`).
- `HeartbeatStatus::Dead` means only "the last ping is older than the heartbeat
  window" — never "the machine was removed". The cull job runs only for
  policies with `require_heartbeat` set, and that column defaults to off, so a
  machine stays `DEAD` indefinitely while its row and its seat survive, and
  `Client::ping_heartbeat` revives it.
- `HeartbeatStatus::Dead` never arrives on a ping, reset or create response. A
  ping writes `last_heartbeat_at = now` and derives the status from that same
  timestamp, so it always answers `Alive` or `Resurrected`; reset and create
  answer `NotStarted`; and validate returns `HEARTBEAT_DEAD` only for a
  `scope.fingerprint` match under a `require_heartbeat` policy. It *does*
  arrive anywhere else: the machine embedded in a `.mach` file, the one
  returned by `Client::generate_offline_proof`, the ones from
  `Client::get_machine` and `Client::list_machines` — and the one from
  `Client::update_machine`, which is a *write* but never touches the
  heartbeat column, so its verdict is genuine too. The rule is not
  write-vs-read: a response is `Dead`-free only when the server derived the
  status from a `last_heartbeat_at` that same request just wrote.
  Never stop the ping loop on a status; a `404` from the ping is the only
  terminal signal and the cue to re-activate
  (`src/models/machine.rs::HeartbeatStatus`).
- The machine heartbeat window is set by `policy.heartbeat_duration`; 600s is
  only the fallback used when that column is null. Read the real one with
  `Client::effective_heartbeat_window(license_id)`, and size the timer with
  `Client::recommended_heartbeat_interval(license_id)` — one call at startup,
  not one per tick. Do **not** derive it from `next_heartbeat_at` on a
  create/ping/reset response: those queries omit the policy join, so the field
  is computed against the 600s fallback there whatever the policy says, and a
  client trusting it pings too slowly and its machines go `DEAD` on schedule.
  `MachineAttributes::observed_heartbeat_window` recovers the genuine window,
  but only from a response whose query joined `policies` — a verified machine
  file, an offline proof, `get_machine`, or `list_machines`. Note that
  `update_machine` falls on the *fallback* side of that split even though its
  `heartbeat_status` is real: the two fields do not divide the same way
  (`src/models/machine.rs::HeartbeatStatus`).
- Reading the policy goes through `Client::get_license_policy(license_id)`, not
  `Client::get_policy(policy_id)`. The latter needs the `policy.read`
  permission, which the licence-key role does not hold and cannot be granted,
  so it answers `403` for every licence-key caller. Both return the same
  resource.
- `Client::get_license` and `Client::get_license_policy` are **not**
  licence-scoped server-side: unlike validate and check-out they never call the
  server's `require_license_scope`, so a licence key can read any licence in
  the account, `attributes.key` in plaintext included. No machine route calls
  it either, and the licence-key role holds `machine.read`, `machine.update`
  and `machine.delete` — so a licence key can read, patch and delete any
  machine in the account. Reported upstream; the SDK cannot narrow what the
  server allows. A machine resource carries `license_id` and `policy_id`, and
  a `.mach` signs them; `verify_license_and_machine` is how to prove a
  machine file belongs to a licence you hold.
  `ListMachinesOptions::license_id` remains the way to ask the server.
- The server does not reap process rows. The 30-second process heartbeat window
  and its delete-on-expiry sweep exist in a worker that has no call site and no
  scheduler tick, so no process is ever marked dead and no row is ever removed.
  `Client::create_process` increments the licence's `machines_process_count`
  against the policy's `max_processes` and nothing decrements it on its own, so
  a process registered and abandoned holds its slot permanently. Releasing it
  needs an explicit `Client::delete_process` (or
  `Client::delete_machine_processes` for a machine's whole set) — call one on a
  shutdown path that actually runs. There is no `Drop`-based equivalent:
  `Drop` cannot be `async`. Keeping PIDs stable bounds the damage if that path
  is missed (`src/models/machine.rs::Pid`).
- Quick-validate's `last_validated_at` write is skipped whenever the request
  carries an `Origin` header, and the two responses are identical. This SDK
  never sets `Origin`, but a proxy that does turns the write off silently
  (`src/client.rs::Client::quick_validate`).
- Freshly created policies report `"DENY_ACCESS"` and `"NO_RESURRECTION"` as
  defaults, neither of which is a real variant. This crate treats any
  unrecognized policy-field value as the "no restriction" variant, matching
  actual server behaviour rather than the literal string
  (`src/models/policy.rs`).
- The `blocking` cargo feature is declared but has no code behind it yet;
  there is no synchronous wrapper around `Client` today.
- `Client::check_for_upgrade` answers `UpgradeCheck::NoUpdateOffered` for the
  server's `204 No Content`, which covers **two** situations: no newer release
  exists, and one exists that this licence has expired out of. The server
  refuses to distinguish them on purpose — a denial would leak that a version
  the caller cannot have is out there. Report it as *no update available*,
  never as *you are on the latest version*.
- `Client::list_machines` and `Client::list_releases` are offset paginated
  (`page[number]`/`page[size]`, with a `meta.page` total) while every other
  listing here is keyset. The machine listing has no
  `page[after]`, and no `filter[fingerprint]` either — `filter[q]` is a
  substring search across name/hostname/fingerprint, so
  `Client::find_machine_by_fingerprint` narrows with it and then matches
  exactly client-side.
- `Client::health` is the only call that sends no credential. The server
  resolves a request's credential before consulting its public-route list, and
  in singleplayer mode it does so even for a path with no account segment — so
  a credential the policy refuses would `401` the one call meant to isolate
  that failure from a host-header misconfiguration.
- `tests/fixtures/ml-dsa/` holds the server's own ML-DSA-87 conformance
  vectors: a licence file, a machine file, certificates signed under the wrong
  context, proofs and signed replies. The licence and machine vectors carry
  every attribute the server serializes and verify end to end. Machine files
  written by the server's real encoder are in
  `tests/fixtures/machine-file-ml-dsa/` and verify end to end too; the rest of
  the licence and machine coverage uses files built in-process.

## Documentation

- [docs.rs/tamga](https://docs.rs/tamga) — generated API reference.
- [tamga.sh](https://tamga.sh) — product and API documentation.
- [`SECURITY.md`](SECURITY.md) — threat model, what counts as a vulnerability
  here, and how to report one privately.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — dev setup, commands, MSRV policy.

## License

Dual-licensed under either of

- MIT ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
