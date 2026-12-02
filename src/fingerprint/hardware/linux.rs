//! Linux reader: plain file reads under `/sys`, `/run`, `/proc`, `/etc` and
//! `/var`. Nothing here spawns a process or looks anything up on `PATH`.
//!
//! One root prefix covers every path, so a test can point the whole reader at
//! a fake tree: `<root>/sys`, `<root>/run`, `<root>/proc`, `<root>/etc`,
//! `<root>/var`. Files are read as bytes and judged byte by byte.

use std::fs;
use std::io::Read as _;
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

/// The most any identifier file (a serial, an id, a udev record) may hold.
const MAX_FILE_BYTES: u64 = 1 << 16;
/// `mountinfo` has one line per mount, so it gets a larger bound.
const MAX_MOUNTINFO_BYTES: u64 = 1 << 23;

/// A file's bytes, wiped when dropped. `ENOENT` is `missing`, `EACCES`
/// `permission-denied`, anything else `io-error`.
///
/// Only a regular file is read, and at most `MAX_FILE_BYTES` of it. A symlink to
/// an endless device must not exhaust memory, and a FIFO must not hang the
/// caller: opening a FIFO for reading blocks until a writer appears, so the type
/// is checked with `stat` **before** the open. A file over the bound is an
/// `io-error`.
///
/// Limit: between the `stat` and the `open` the path could be swapped for a
/// FIFO. That needs write access to the directory (these are root-owned system
/// paths), and closing it would need `O_NONBLOCK`, whose value differs per
/// architecture and cannot be named without a new dependency. The file is
/// checked again after the open (`fstat`) so a swap to anything else is still
/// refused.
fn read_bytes(path: &Path) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
    read_bounded(path, MAX_FILE_BYTES)
}

fn read_bounded(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
    let io = |err: std::io::Error| Unavailable::from_io(&err);
    let not_a_regular_file = Unavailable::IoError { os_code: None };
    if !fs::metadata(path).map_err(io)?.is_file() {
        return Err(not_a_regular_file);
    }
    // Checked again on the open file (`fstat`), so a path swapped for something
    // else after the `stat` is still refused.
    let file = fs::File::open(path).map_err(io)?;
    let file = file
        .metadata()
        .map_err(io)?
        .is_file()
        .then_some(file)
        .ok_or(not_a_regular_file)?;
    // An identifier file is read into a buffer sized for its bound up front, so
    // the buffer never grows and leaves unwiped copies of a serial behind.
    // `mountinfo` holds mount paths, not hardware values, and may be megabytes,
    // so it is allowed to grow.
    let capacity = if limit <= MAX_FILE_BYTES {
        usize::try_from(limit + 1).unwrap_or(0)
    } else {
        0
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(limit + 1).read_to_end(&mut bytes).map_err(io)?;
    if bytes.len() as u64 > limit {
        return Err(not_a_regular_file);
    }
    Ok(bytes)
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

        disk_serial(udev.as_ref(), || {
            let controller = nvme_controller(disk_name.as_deref()?)?;
            candidate_file(
                &self.path("sys/class/nvme").join(controller).join("serial"),
                |raw| normalise::serial(raw).and_then(gate),
            )
        })
    }

    /// `maj:min` of the filesystem mounted at `/`: field 3 of the **last**
    /// `mountinfo` line whose field 5 is exactly `/`.
    fn root_device(&self) -> Result<String, Unavailable> {
        let mountinfo = read_bounded(&self.path("proc/self/mountinfo"), MAX_MOUNTINFO_BYTES)?;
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
    let assigned = read_bytes(&interface.join("addr_assign_type")).ok()?;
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
    let address = read_bytes(&interface.join("address")).ok()?;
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

/// The disk's serial from its candidates in order: udev `ID_SERIAL_SHORT`, udev
/// `ID_SCSI_SERIAL`, then the NVMe controller's `serial` file. A udev record
/// that exists but could not be read is that candidate's reason, and the next
/// candidate is still tried.
fn disk_serial(
    udev: Option<&Result<Zeroizing<Vec<u8>>, Unavailable>>,
    nvme: impl Fn() -> Option<Reading>,
) -> Reading {
    let short = || udev_candidate(udev, "ID_SERIAL_SHORT");
    let scsi = || udev_candidate(udev, "ID_SCSI_SERIAL");
    first_usable([&short as &dyn Fn() -> Option<Reading>, &scsi, &nvme])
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch directory removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("tamga-hw-linux-{label}-{}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn an_identifier_file_over_the_bound_is_an_io_error_not_an_allocation() {
        let scratch = Scratch::new("big");
        let big = scratch.0.join("big");
        fs::write(
            &big,
            vec![b'A'; usize::try_from(MAX_FILE_BYTES).unwrap() + 1],
        )
        .unwrap();
        assert_eq!(
            read_bytes(&big).unwrap_err(),
            Unavailable::IoError { os_code: None }
        );

        let fits = scratch.0.join("fits");
        fs::write(&fits, vec![b'A'; usize::try_from(MAX_FILE_BYTES).unwrap()]).unwrap();
        assert_eq!(read_bytes(&fits).unwrap().len() as u64, MAX_FILE_BYTES);
    }

    #[test]
    fn a_directory_where_a_file_is_expected_is_an_io_error() {
        let scratch = Scratch::new("dir");
        assert!(matches!(
            read_bytes(&scratch.0),
            Err(Unavailable::IoError { .. })
        ));
    }

    #[test]
    fn a_missing_file_is_missing() {
        let scratch = Scratch::new("none");
        assert_eq!(
            read_bytes(&scratch.0.join("absent")).unwrap_err(),
            Unavailable::Missing
        );
    }

    #[test]
    fn nvme_controllers_come_only_from_exact_nvme_n_m_names() {
        assert_eq!(nvme_controller("nvme0n1").as_deref(), Some("nvme0"));
        assert_eq!(nvme_controller("nvme12n34").as_deref(), Some("nvme12"));
        for other in [
            "nvme0c1n1",
            "nvme0",
            "nvmen1",
            "nvme0n",
            "sda",
            "nvme0n1p1",
            "",
        ] {
            assert_eq!(nvme_controller(other), None, "{other:?}");
        }
    }

    #[test]
    fn device_numbers_are_two_digit_runs_around_one_colon() {
        assert_eq!(device_numbers(b" 8:0\n").as_deref(), Ok("8:0"));
        for bad in [
            &b""[..],
            b"8",
            b"8:",
            b":0",
            b"8:0:1",
            b"a:0",
            b"../..:0",
            b"8:0/x",
        ] {
            assert_eq!(device_numbers(bad), Err(Unavailable::Missing));
        }
    }

    /// A host with many mounts has a `mountinfo` far over 64 KiB; capping it at
    /// the identifier-file bound would silently lose the `/` line and fall back
    /// to a weaker source, so it is read in full.
    #[test]
    fn a_mountinfo_over_100_kb_is_read_in_full() {
        let scratch = Scratch::new("mountinfo");
        let mut text = String::new();
        for index in 0..2500 {
            text.push_str(&format!(
                "{} 28 0:{} / /var/lib/containers/storage/overlay/{index:0>64}/merged rw,relatime - overlay overlay rw\n",
                100 + index,
                100 + index
            ));
        }
        text.push_str("28 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n");
        assert!(text.len() > 100_000, "{} bytes", text.len());
        let proc_self = scratch.0.join("proc/self");
        fs::create_dir_all(&proc_self).unwrap();
        fs::write(proc_self.join("mountinfo"), &text).unwrap();

        let reader = LinuxReader::at(&scratch.0);
        assert_eq!(reader.root_device().as_deref(), Ok("8:1"));
    }

    #[test]
    fn a_mountinfo_over_its_own_bound_is_an_io_error() {
        let scratch = Scratch::new("mountinfo-huge");
        let proc_self = scratch.0.join("proc/self");
        fs::create_dir_all(&proc_self).unwrap();
        fs::write(
            proc_self.join("mountinfo"),
            vec![b'x'; usize::try_from(MAX_MOUNTINFO_BYTES).unwrap() + 1],
        )
        .unwrap();
        assert_eq!(
            LinuxReader::at(&scratch.0).root_device().unwrap_err(),
            Unavailable::IoError { os_code: None }
        );
    }

    fn write(root: &Path, relative: &str, text: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// A plain `/dev/sda` machine whose root filesystem is `8:0`; the udev
    /// record is left to the caller.
    #[cfg(unix)]
    fn plain_disk(scratch: &Scratch) {
        let root = &scratch.0;
        write(
            root,
            "proc/self/mountinfo",
            "28 1 8:0 / / rw - ext4 /dev/sda rw\n",
        );
        write(root, "sys/devices/pci/sda/dev", "8:0\n");
        fs::create_dir_all(root.join("sys/dev/block")).unwrap();
        std::os::unix::fs::symlink("../../devices/pci/sda", root.join("sys/dev/block/8:0"))
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_udev_record_is_the_sources_reason_not_a_fallthrough() {
        let scratch = Scratch::new("udev-dir");
        plain_disk(&scratch);
        // A directory where the udev file should be: readable as nothing.
        fs::create_dir_all(scratch.0.join("run/udev/data/b8:0")).unwrap();
        let reader = LinuxReader::at(&scratch.0);
        assert_eq!(
            reader.read(Source::BootDiskSerial).unwrap_err(),
            Unavailable::IoError { os_code: None }
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_disk_with_no_udev_record_and_no_nvme_name_is_missing() {
        let scratch = Scratch::new("no-udev");
        plain_disk(&scratch);
        let reader = LinuxReader::at(&scratch.0);
        assert_eq!(
            reader.read(Source::BootDiskSerial).unwrap_err(),
            Unavailable::Missing
        );
    }

    #[test]
    fn a_failed_udev_read_and_a_failed_candidate_file_keep_their_reasons() {
        let denied = Err(Unavailable::PermissionDenied);
        assert_eq!(
            udev_candidate(Some(&denied), "ID_SERIAL_SHORT"),
            Some(Err(Unavailable::PermissionDenied))
        );
        assert!(udev_candidate(None, "ID_SERIAL_SHORT").is_none());

        // A directory where a candidate file should be is an io-error, and it
        // still counts as an existing candidate.
        let scratch = Scratch::new("candidate-dir");
        let found = candidate_file(&scratch.0, |_| unreachable!("nothing was read"));
        assert!(matches!(found, Some(Err(Unavailable::IoError { .. }))));
    }

    #[cfg(unix)]
    #[test]
    fn an_interface_whose_device_is_not_a_symlink_is_skipped() {
        let scratch = Scratch::new("nic-dir");
        let interface = scratch.0.join("sys/class/net/eth0");
        write(&scratch.0, "sys/class/net/eth0/addr_assign_type", "0\n");
        write(
            &scratch.0,
            "sys/class/net/eth0/address",
            "52:54:00:12:34:56\n",
        );
        // `device` is a plain directory here, not the link real sysfs has.
        fs::create_dir_all(interface.join("device")).unwrap();
        assert!(eligible_mac(&interface).is_none());
        assert_eq!(
            LinuxReader::at(&scratch.0)
                .read(Source::PermanentMac)
                .unwrap_err(),
            Unavailable::Missing
        );
    }

    /// mountinfo fields are separated by ASCII spaces only. A path holding a
    /// non-breaking space (U+00A0) or another Unicode space must not shift the
    /// fields: a Unicode-aware splitter would lose the `/` line and silently
    /// skip the boot disk.
    #[test]
    fn mountinfo_fields_split_on_ascii_spaces_only() {
        let scratch = Scratch::new("mountinfo-nbsp");
        let text = "36 35 8:7 /a\u{a0}b /mnt\u{2003}x rw - ext4 /dev/sda7 rw\n\
                    36 35 8:1 /a\u{a0}b / rw - ext4 /dev/sda1 rw\n";
        write(&scratch.0, "proc/self/mountinfo", text);
        assert_eq!(
            LinuxReader::at(&scratch.0).root_device().as_deref(),
            Ok("8:1")
        );
    }

    #[test]
    fn a_root_line_with_a_malformed_device_number_is_missing_not_a_fallback() {
        let scratch = Scratch::new("mountinfo-bad-device");
        // The last `/` line wins even though it is malformed; an earlier valid
        // one must not be used instead.
        let text = "28 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                    29 1 ../..:0 / / rw - ext4 /dev/x rw\n";
        write(&scratch.0, "proc/self/mountinfo", text);
        assert_eq!(
            LinuxReader::at(&scratch.0).root_device().unwrap_err(),
            Unavailable::Missing
        );
    }

    #[test]
    fn mountinfo_without_a_root_line_or_file_is_missing() {
        let scratch = Scratch::new("mountinfo-none");
        assert_eq!(
            LinuxReader::at(&scratch.0).root_device().unwrap_err(),
            Unavailable::Missing
        );
        write(
            &scratch.0,
            "proc/self/mountinfo",
            "28 1 8:1 / /boot rw - ext4 /dev/sda1 rw\n\nshort\n",
        );
        assert_eq!(
            LinuxReader::at(&scratch.0).root_device().unwrap_err(),
            Unavailable::Missing
        );
    }

    /// A udev record that could not be read (EACCES) is that candidate's reason,
    /// and the NVMe controller's serial is still tried. The error is injected,
    /// not produced with file modes, so the test means the same for every user
    /// (root ignores permission bits).
    #[test]
    fn an_unreadable_udev_record_falls_through_to_the_nvme_serial() {
        let denied = Err(Unavailable::PermissionDenied);
        let nvme = || Some(Ok(Zeroizing::new("NVME-SERIAL-1".to_owned())));
        assert_eq!(
            disk_serial(Some(&denied), nvme).unwrap().as_str(),
            "NVME-SERIAL-1"
        );

        // With nothing usable behind it, the udev error is the reason reported.
        let nothing = || None;
        assert_eq!(
            disk_serial(Some(&denied), nothing).unwrap_err(),
            Unavailable::PermissionDenied
        );
        // No udev file and no NVMe: missing.
        assert_eq!(
            disk_serial(None, nothing).unwrap_err(),
            Unavailable::Missing
        );
    }

    /// The `dev` file and the mountinfo field both end up in a path under
    /// `/sys/dev/block` and `/run/udev/data`, so anything that is not
    /// `digits:digits` is refused before it is joined.
    #[test]
    fn a_device_number_that_could_steer_a_path_is_refused() {
        for hostile in [
            &b"../../etc:0"[..],
            b"8:0/../..",
            b"8:0\n9:9",
            b"/8:0",
            b"8:-1",
            b"8: 0",
            b"\xff:0",
            b"8:0\0",
        ] {
            assert_eq!(
                device_numbers(hostile),
                Err(Unavailable::Missing),
                "{hostile:?}"
            );
        }
        assert_eq!(device_numbers(b"259:0").as_deref(), Ok("259:0"));
    }

    /// A FIFO where an identifier file should be is refused without being
    /// opened: opening one for reading would block until a writer appeared.
    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let scratch = Scratch::new("fifo");
        let fifo = scratch.0.join("machine-id");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(
            made.is_ok_and(|status| status.success()),
            "mkfifo is needed for this test"
        );

        let (sender, receiver) = std::sync::mpsc::channel();
        let target = fifo.clone();
        std::thread::spawn(move || {
            let _ = sender.send(read_bytes(&target));
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("reading a FIFO must not block");
        assert_eq!(result.unwrap_err(), Unavailable::IoError { os_code: None });

        // The same through the source: a FIFO at /etc/machine-id is an io-error.
        write(
            &scratch.0,
            "var/lib/dbus/machine-id",
            "0123456789abcdef0123456789abcdef\n",
        );
        fs::create_dir_all(scratch.0.join("etc")).unwrap();
        let etc_fifo = scratch.0.join("etc/machine-id");
        assert!(std::process::Command::new("mkfifo")
            .arg(&etc_fifo)
            .status()
            .is_ok_and(|status| status.success()));
        let reader = LinuxReader::at(&scratch.0);
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(reader.read(Source::OsMachineId).map(|v| v.to_string()));
        });
        let read = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("detect must not hang on a FIFO");
        // The FIFO is an existing, unusable first candidate; the dbus copy is
        // still tried and wins.
        assert_eq!(read.as_deref(), Ok("0123456789abcdef0123456789abcdef"));
    }

    /// Real files holding recognisable values that every source rejects: what a
    /// failed detection prints (Display, Debug, the error chain, each reason)
    /// must not contain any of them.
    #[cfg(unix)]
    #[test]
    fn a_failed_detection_never_prints_a_value_it_read() {
        use crate::fingerprint::hardware::Detector;

        const MARK: &str = "SECRETMARK";
        let scratch = Scratch::new("redaction");
        plain_disk(&scratch);
        let root = &scratch.0;
        // A control byte in the serial (missing) and a filler in the SCSI one.
        write(
            root,
            "run/udev/data/b8:0",
            &format!("E:ID_SERIAL_SHORT={MARK}\u{1}RAW\nE:ID_SCSI_SERIAL=To be filled by O.E.M.\n"),
        );
        // A NIC whose address file is not a MAC.
        write(root, "sys/devices/pci/net/eth0/addr_assign_type", "0\n");
        write(
            root,
            "sys/devices/pci/net/eth0/address",
            &format!("{MARK}-not-a-mac\n"),
        );
        fs::create_dir_all(root.join("sys/class/net")).unwrap();
        std::os::unix::fs::symlink(
            "../../devices/pci/net/eth0",
            root.join("sys/class/net/eth0"),
        )
        .unwrap();
        std::os::unix::fs::symlink("../..", root.join("sys/devices/pci/net/eth0/device")).unwrap();
        // A machine id with an embedded NUL.
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/machine-id"), format!("{MARK}\0tail\n")).unwrap();

        let reader = LinuxReader::at(root);
        let detector = Detector::new("0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40")
            .unwrap()
            .allow_os_install_ids(true);
        let err = detector.detect_with(&reader).unwrap_err();

        let mut shown = crate::fingerprint::hardware::printed_chain(&err);
        shown.push(format!("{detector:?}"));
        for source in [
            Source::BootDiskSerial,
            Source::PermanentMac,
            Source::OsMachineId,
        ] {
            let reason = reader.read(source).unwrap_err();
            shown.push(format!("{reason} {reason:?}"));
        }
        for text in &shown {
            assert!(!text.contains(MARK), "{text}");
            assert!(!text.contains("O.E.M."), "{text}");
        }
        assert!(
            err.to_string().contains("boot-disk-serial=missing"),
            "{err}"
        );
        assert!(err.to_string().contains("os-machine-id=missing"), "{err}");
    }

    /// The identifier read buffer is sized for its bound up front. A read that
    /// had to grow would leave unwiped copies of a serial in freed memory, so a
    /// small file read must still hand back the full pre-sized capacity.
    #[test]
    fn an_identifier_read_does_not_regrow_its_buffer() {
        let scratch = Scratch::new("capacity");
        let file = scratch.0.join("serial");
        fs::write(&file, b"SN-1\n").unwrap();
        let bytes = read_bytes(&file).unwrap();
        assert_eq!(bytes.as_slice(), b"SN-1\n");
        assert!(
            bytes.capacity() as u64 > MAX_FILE_BYTES,
            "capacity {} is below the {MAX_FILE_BYTES}-byte bound plus one",
            bytes.capacity()
        );
    }
}
