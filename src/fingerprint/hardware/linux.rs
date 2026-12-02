//! Linux reader: plain file reads under `/sys`, `/run`, `/proc`, `/etc` and
//! `/var`. Nothing here spawns a process or looks anything up on `PATH`.
//!
//! One root prefix covers every path, so a test can point the whole reader at
//! a fake tree: `<root>/sys`, `<root>/run`, `<root>/proc`, `<root>/etc`,
//! `<root>/var`. Files are read as bytes and judged byte by byte.

use std::fs;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::fallback::first_usable;
use super::normalise;
use super::placeholder::gate;
use super::{Reader, Reading, Source, Unavailable};

/// More hops than this through partitions and device-mapper or md layers is
/// a loop or an absurd stack, reported as `io-error`.
const MAX_CHAIN_STEPS: usize = 32;

/// Boot disk first, then the NIC; `os-machine-id` last (opt-in only).
const ORDER: &[Source] = &[
    Source::BootDiskSerial,
    Source::PermanentMac,
    Source::OsMachineId,
];

/// The Linux reader over the filesystem rooted at `root` (`/` for the real
/// machine).
#[derive(Debug, Clone)]
pub(super) struct LinuxReader {
    root: PathBuf,
}

impl LinuxReader {
    #[cfg(target_os = "linux")]
    pub(super) fn system() -> Self {
        Self::at("/")
    }

    pub(super) fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }
}

impl Reader for LinuxReader {
    fn default_order(&self) -> &'static [Source] {
        ORDER
    }

    fn read(&self, source: Source) -> Reading {
        match source {
            Source::BootDiskSerial => self.boot_disk_serial(),
            Source::PermanentMac => self.permanent_mac(),
            Source::SmbiosSystemUuid => {
                let raw = read_bytes(&self.path("sys/class/dmi/id/product_uuid"))?;
                normalise::uuid_text(&raw).and_then(gate)
            }
            Source::SmbiosSerial => first_usable([
                &(|| self.serial_file("sys/class/dmi/id/product_serial"))
                    as &dyn Fn() -> Option<Reading>,
                &(|| self.serial_file("sys/class/dmi/id/board_serial")),
            ]),
            Source::OsMachineId => first_usable([
                &(|| self.machine_id_file("etc/machine-id")) as &dyn Fn() -> Option<Reading>,
                &(|| self.machine_id_file("var/lib/dbus/machine-id")),
            ]),
            Source::PlatformUuid => Err(Unavailable::NotOnThisPlatform),
        }
    }
}

/// A file's bytes, wiped when dropped. `ENOENT` is `missing`, `EACCES`
/// `permission-denied`, anything else `io-error`.
fn read_bytes(path: &Path) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|err| Unavailable::from_io(&err))
}

/// A candidate file: `None` if it does not exist, otherwise its finished
/// result.
fn candidate_file(path: &Path, finish: impl Fn(&[u8]) -> Reading) -> Option<Reading> {
    match read_bytes(path) {
        Err(Unavailable::Missing) => None,
        Err(other) => Some(Err(other)),
        Ok(raw) => Some(finish(&raw)),
    }
}

impl LinuxReader {
    fn serial_file(&self, relative: &str) -> Option<Reading> {
        candidate_file(&self.path(relative), |raw| {
            normalise::serial(raw).and_then(gate)
        })
    }

    fn machine_id_file(&self, relative: &str) -> Option<Reading> {
        candidate_file(&self.path(relative), |raw| {
            normalise::machine_id(raw).and_then(gate)
        })
    }

    // ── boot-disk-serial ────────────────────────────────────────────────

    fn boot_disk_serial(&self) -> Reading {
        let root_device = self.root_device()?;
        let disk = self.physical_disk(&root_device)?;
        let disk_name = disk
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned);

        let dev = read_bytes(&disk.join("dev"))?;
        let dev = device_numbers(&dev)?;
        let udev_path = self.path("run/udev/data").join(format!("b{dev}"));
        let udev = match read_bytes(&udev_path) {
            Ok(raw) => Some(Ok(raw)),
            Err(Unavailable::Missing) => None,
            Err(other) => Some(Err(other)),
        };

        let short = || udev_candidate(udev.as_ref(), "ID_SERIAL_SHORT");
        let scsi = || udev_candidate(udev.as_ref(), "ID_SCSI_SERIAL");
        let nvme = || {
            let controller = nvme_controller(disk_name.as_deref()?)?;
            candidate_file(
                &self.path("sys/class/nvme").join(controller).join("serial"),
                |raw| normalise::serial(raw).and_then(gate),
            )
        };

        first_usable([&short as &dyn Fn() -> Option<Reading>, &scsi, &nvme])
    }

    /// `maj:min` of the filesystem mounted at `/`: field 3 of the **last**
    /// `mountinfo` line whose field 5 is exactly `/`.
    fn root_device(&self) -> Result<String, Unavailable> {
        let mountinfo = read_bytes(&self.path("proc/self/mountinfo"))?;
        let majmin = mountinfo
            .split(|byte| *byte == b'\n')
            .filter_map(|line| {
                let mut fields = line.split(|byte| *byte == b' ');
                let majmin = fields.nth(2)?;
                let mount_point = fields.nth(1)?;
                (mount_point == b"/").then_some(majmin)
            })
            .next_back()
            .ok_or(Unavailable::Missing)?;
        device_numbers(majmin)
    }

    /// Follows `sys/dev/block/<maj:min>` down to the physical disk's
    /// directory. A directory with a `partition` file is a partition (go to its
    /// parent); one with a `dm` or `md` subdirectory is a device-mapper or md
    /// device (go to the bytewise-first entry of its `slaves/`); anything else
    /// is the disk. Devices are recognised by these markers, never by name.
    /// More than [`MAX_CHAIN_STEPS`] hops is `io-error`.
    fn physical_disk(&self, majmin: &str) -> Result<PathBuf, Unavailable> {
        let mut device = canonical(&self.path("sys/dev/block").join(majmin))?;
        let mut hops = 0usize;
        loop {
            device = if device.join("partition").is_file() {
                device
                    .parent()
                    .map(Path::to_path_buf)
                    .ok_or(Unavailable::Missing)?
            } else if device.join("dm").is_dir() || device.join("md").is_dir() {
                first_slave(&device)?
            } else {
                return Ok(device);
            };
            hops += 1;
            if hops > MAX_CHAIN_STEPS {
                return Err(Unavailable::IoError { os_code: None });
            }
        }
    }

    // ── permanent-mac ───────────────────────────────────────────────────

    /// The first eligible interface, by bytewise name order.
    fn permanent_mac(&self) -> Reading {
        let net = self.path("sys/class/net");
        let entries = fs::read_dir(&net).map_err(|err| Unavailable::from_io(&err))?;
        let mut names = Vec::new();
        for entry in entries {
            names.push(entry.map_err(|err| Unavailable::from_io(&err))?.file_name());
        }
        names.sort();

        names
            .iter()
            .filter(|name| name.as_encoded_bytes() != b"lo")
            .find_map(|name| eligible_mac(&net.join(name)))
            .ok_or(Unavailable::Missing)
    }
}

/// The finished MAC of `interface` if it is an eligible permanent hardware
/// NIC, `None` if any test fails (an ineligible interface is skipped, never
/// an error).
fn eligible_mac(interface: &Path) -> Option<Zeroizing<String>> {
    let assigned = fs::read(interface.join("addr_assign_type")).ok()?;
    if normalise::trim_ascii(&assigned) != b"0" {
        return None;
    }
    let device = interface.join("device");
    if !fs::symlink_metadata(&device).ok()?.file_type().is_symlink() {
        return None;
    }
    let subsystem = fs::read_link(device.join("subsystem")).ok()?;
    if subsystem.file_name().is_some_and(|name| name == "usb") {
        return None;
    }
    let address = fs::read(interface.join("address")).ok()?;
    let mac = normalise::mac_text(&address).ok()?;
    if normalise::is_unowned_mac(&mac) {
        return None;
    }
    gate(mac).ok()
}

fn canonical(path: &Path) -> Result<PathBuf, Unavailable> {
    fs::canonicalize(path).map_err(|err| Unavailable::from_io(&err))
}

/// The target of the bytewise-first `slaves/` entry. No entry is `missing`.
fn first_slave(device: &Path) -> Result<PathBuf, Unavailable> {
    let slaves = device.join("slaves");
    let entries = fs::read_dir(&slaves).map_err(|err| Unavailable::from_io(&err))?;
    let mut names = Vec::new();
    for entry in entries {
        names.push(entry.map_err(|err| Unavailable::from_io(&err))?.file_name());
    }
    names.sort();
    let first = names.first().ok_or(Unavailable::Missing)?;
    canonical(&slaves.join(first))
}

/// `maj:min` from a `dev` file or a mountinfo field: two runs of ASCII digits
/// around a colon, trimmed. Anything else is `missing`, which also keeps a
/// hostile value from steering a path.
fn device_numbers(raw: &[u8]) -> Result<String, Unavailable> {
    let text = normalise::trim_ascii(raw);
    let mut parts = text.split(|byte| *byte == b':');
    fn digits(part: Option<&[u8]>) -> Option<&[u8]> {
        part.filter(|part| !part.is_empty() && part.iter().all(u8::is_ascii_digit))
    }
    match (digits(parts.next()), digits(parts.next()), parts.next()) {
        (Some(major), Some(minor), None) => {
            let mut out = String::with_capacity(text.len());
            out.extend(major.iter().map(|byte| char::from(*byte)));
            out.push(':');
            out.extend(minor.iter().map(|byte| char::from(*byte)));
            Ok(out)
        }
        _ => Err(Unavailable::Missing),
    }
}

/// One udev candidate: `None` when the file or the key is absent, otherwise the
/// finished result for `key`'s value (or the reason the file could not be read).
pub(super) fn udev_candidate(
    udev: Option<&Result<Zeroizing<Vec<u8>>, Unavailable>>,
    key: &str,
) -> Option<Reading> {
    match udev? {
        Err(reason) => Some(Err(*reason)),
        Ok(raw) => udev_value(raw, key).map(|value| normalise::serial(value).and_then(gate)),
    }
}

/// The value of `key` in a udev data file.
///
/// Lines end at LF only (a lone CR, VT, FF or Unicode separator does not end
/// one). A line counts only if it starts exactly with `E:`, the key matches
/// exactly, and the value is everything after the first `=`. For a repeated key
/// the first line wins. The file is never decoded as a whole.
fn udev_value<'a>(data: &'a [u8], key: &str) -> Option<&'a [u8]> {
    data.split(|byte| *byte == b'\n').find_map(|line| {
        let entry = line.strip_prefix(b"E:")?;
        let value = entry.strip_prefix(key.as_bytes())?.strip_prefix(b"=")?;
        Some(value)
    })
}

/// `nvme<N>` for a disk named exactly `nvme<N>n<M>`; `None` for anything else
/// (multipath names such as `nvme0c1n1` have no NVMe fallback, and the parent
/// directory's name is never used).
fn nvme_controller(disk_name: &str) -> Option<String> {
    let rest = disk_name.strip_prefix("nvme")?;
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let (controller, namespace) = rest.split_once('n')?;
    (digits(controller) && digits(namespace)).then(|| format!("nvme{controller}"))
}
