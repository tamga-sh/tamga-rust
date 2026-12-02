//! Linux reader: plain file reads under `/proc`, `/sys`, `/run` and `/etc`.
//!
//! The roots are a parameter so the tests can point them at a fake tree. Nothing
//! here spawns a process or looks anything up on `PATH`.
//!
//! This file only *acquires* raw text. Turning it into a normalised, placeholder-
//! checked value is the job of the pure functions next to it.

use std::fs;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::Unavailable;

/// The directories the reader looks under. [`Roots::system`] is the real
/// machine; tests build their own.
#[derive(Debug, Clone)]
pub(super) struct Roots {
    pub(super) proc: PathBuf,
    pub(super) sys: PathBuf,
    pub(super) run: PathBuf,
    pub(super) etc: PathBuf,
    pub(super) var: PathBuf,
}

impl Roots {
    pub(super) fn system() -> Self {
        Self {
            proc: PathBuf::from("/proc"),
            sys: PathBuf::from("/sys"),
            run: PathBuf::from("/run"),
            etc: PathBuf::from("/etc"),
            var: PathBuf::from("/var"),
        }
    }
}

/// A file's contents, wiped when dropped.
pub(super) type Raw = Zeroizing<String>;

fn read(path: &Path) -> Result<Raw, Unavailable> {
    fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|err| Unavailable::from_io(&err))
}

/// The raw inputs for `boot-disk-serial`.
#[derive(Debug)]
pub(super) struct DiskRaw {
    /// `/run/udev/data/b<maj>:<min>` of the physical disk, if udev wrote one.
    pub(super) udev: Option<Raw>,
    /// `/sys/class/nvme/<ctrl>/serial`, if the disk is an NVMe namespace.
    pub(super) nvme: Option<Raw>,
}

/// `maj:min` of the filesystem mounted at `/`.
///
/// `mountinfo` fields: `id parent maj:min root mountpoint options ...`. The
/// mount point has spaces and a few other bytes octal-escaped, but `/` is
/// never escaped, so a plain comparison is exact. When several mounts sit at
/// `/` (an initramfs `rootfs` under the real root), the last one is the
/// visible one.
fn root_device(roots: &Roots) -> Result<String, Unavailable> {
    let mountinfo = read(&roots.proc.join("self/mountinfo"))?;
    mountinfo
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let majmin = fields.nth(2)?;
            let mount_point = fields.nth(1)?;
            (mount_point == "/").then(|| majmin.to_owned())
        })
        .last()
        .ok_or(Unavailable::Missing)
}

/// Resolves `/sys/dev/block/<maj:min>` to the physical disk underneath it.
///
/// A partition resolves to its parent disk. A device-mapper or md device
/// follows its `slaves/` directory; with several slaves the one whose name
/// sorts first bytewise is used, repeatedly, until a device with no slaves is
/// reached. The bound on that walk is a defence against a cyclic fake tree,
/// not something real sysfs reaches.
fn physical_disk(roots: &Roots, majmin: &str) -> Result<PathBuf, Unavailable> {
    const MAX_DEPTH: usize = 16;

    let mut device = canonical(&roots.sys.join("dev/block").join(majmin))?;
    for _ in 0..MAX_DEPTH {
        if let Some(slave) = first_slave(&device)? {
            device = slave;
            continue;
        }
        if device.join("partition").exists() {
            device = device
                .parent()
                .map(Path::to_path_buf)
                .ok_or(Unavailable::Missing)?;
            // A partition's parent can itself be a dm/md device only in a
            // malformed tree; loop again to treat it like any other device.
            continue;
        }
        return Ok(device);
    }
    Err(Unavailable::Missing)
}

fn canonical(path: &Path) -> Result<PathBuf, Unavailable> {
    fs::canonicalize(path).map_err(|err| Unavailable::from_io(&err))
}

/// The slave device with the bytewise-first name, or `None` when the device
/// has no `slaves/` entries.
fn first_slave(device: &Path) -> Result<Option<PathBuf>, Unavailable> {
    let slaves = device.join("slaves");
    let entries = match fs::read_dir(&slaves) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(Unavailable::from_io(&err)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| Unavailable::from_io(&err))?;
        names.push(entry.file_name());
    }
    // `OsString` ordering on Unix is the byte order of the name.
    names.sort();
    match names.first() {
        Some(name) => canonical(&slaves.join(name)).map(Some),
        None => Ok(None),
    }
}

/// The raw text sources for the disk holding `/`.
pub(super) fn boot_disk_raw(roots: &Roots) -> Result<DiskRaw, Unavailable> {
    let root = root_device(roots)?;
    let disk = physical_disk(roots, &root)?;

    let dev = read(&disk.join("dev"))?;
    let udev = match read(&roots.run.join("udev/data").join(format!("b{}", dev.trim()))) {
        Ok(text) => Some(text),
        Err(Unavailable::Missing) => None,
        Err(other) => return Err(other),
    };

    let nvme = match nvme_controller(&disk) {
        Some(controller) => {
            match read(&roots.sys.join("class/nvme").join(controller).join("serial")) {
                Ok(text) => Some(text),
                Err(Unavailable::Missing) => None,
                Err(other) => return Err(other),
            }
        }
        None => None,
    };

    Ok(DiskRaw { udev, nvme })
}

/// `nvme0` for a disk named `nvme0n1`; `None` for any other disk.
fn nvme_controller(disk: &Path) -> Option<String> {
    let name = disk.file_name()?.to_str()?;
    let rest = name.strip_prefix("nvme")?;
    let digits = rest.chars().take_while(char::is_ascii_digit).count();
    let (controller_digits, namespace) = rest.split_at(digits);
    let namespace_digits = namespace.strip_prefix('n')?;
    let all_digits =
        !namespace_digits.is_empty() && namespace_digits.chars().all(|c| c.is_ascii_digit());
    (digits > 0 && all_digits).then(|| format!("nvme{controller_digits}"))
}

/// The raw `address` text of the first eligible NIC.
///
/// Eligible: `addr_assign_type` is `0` (the address came from the hardware),
/// the interface has a `device` link whose subsystem is not `usb`, and it is
/// not `lo`. The caller still has to reject all-zero and broadcast
/// addresses. Names are compared bytewise.
pub(super) fn permanent_mac_raw(roots: &Roots) -> Result<Raw, Unavailable> {
    let net = roots.sys.join("class/net");
    let entries = fs::read_dir(&net).map_err(|err| Unavailable::from_io(&err))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| Unavailable::from_io(&err))?;
        names.push(entry.file_name());
    }
    names.sort();

    for name in names {
        if name == "lo" {
            continue;
        }
        let interface = net.join(&name);
        if !is_permanent_hardware_nic(&interface) {
            continue;
        }
        let address = read(&interface.join("address"))?;
        if is_unusable_mac(address.trim()) {
            continue;
        }
        return Ok(address);
    }
    Err(Unavailable::Missing)
}

fn is_permanent_hardware_nic(interface: &Path) -> bool {
    let Ok(assigned) = fs::read_to_string(interface.join("addr_assign_type")) else {
        return false;
    };
    if assigned.trim() != "0" {
        return false;
    }
    let device = interface.join("device");
    if !device.exists() {
        return false;
    }
    let subsystem = fs::read_link(device.join("subsystem"))
        .ok()
        .and_then(|target| target.file_name().map(|name| name.to_os_string()));
    subsystem.as_deref() != Some(std::ffi::OsStr::new("usb"))
}

/// All-zero or broadcast, in any separator or case.
fn is_unusable_mac(address: &str) -> bool {
    let digits: String = address.chars().filter(char::is_ascii_hexdigit).collect();
    digits.is_empty()
        || digits.chars().all(|c| c == '0')
        || digits.chars().all(|c| c.eq_ignore_ascii_case(&'f'))
}

/// `/sys/class/dmi/id/<file>`: `product_uuid`, `product_serial`, `board_serial`.
pub(super) fn dmi_raw(roots: &Roots, file: &str) -> Result<Raw, Unavailable> {
    read(&roots.sys.join("class/dmi/id").join(file))
}

/// `/etc/machine-id`, then `/var/lib/dbus/machine-id`.
pub(super) fn machine_id_raw(roots: &Roots) -> Result<Raw, Unavailable> {
    match read(&roots.etc.join("machine-id")) {
        Err(Unavailable::Missing) => read(&roots.var.join("lib/dbus/machine-id")),
        other => other,
    }
}
