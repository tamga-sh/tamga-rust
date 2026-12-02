//! The Windows reader, written over a thin system seam.
//!
//! [`WindowsSystem`] is what the `unsafe` code in `windows.rs` implements: each
//! method makes one native call and returns raw bytes or text. Everything that
//! decides what those bytes mean (normalising, the placeholder check, the
//! ordered fallback, the source order) is here and in `smbios.rs` and
//! `windows_buffers.rs`, as ordinary safe code that runs on every OS.

use zeroize::Zeroizing;

use super::fallback::first_usable;
use super::smbios;
use super::windows_buffers::{self, AdapterInfo};
use super::{Reader, Reading, Source, Unavailable};

/// The Windows `smbios-serial`: the system serial, then the baseboard serial.
///
/// Both always exist, so an unusable pair reports the system serial's reason,
/// and the baseboard is not evaluated unless the system serial is unusable.
pub(super) fn smbios_serial_chain(
    system: impl Fn() -> Reading,
    board: impl Fn() -> Reading,
) -> Reading {
    first_usable([
        &(|| Some(system())) as &dyn Fn() -> Option<Reading>,
        &(|| Some(board())),
    ])
}

pub(super) const WINDOWS_ORDER: &[Source] = &[
    Source::SmbiosSystemUuid,
    Source::SmbiosSerial,
    Source::BootDiskSerial,
    Source::PermanentMac,
    Source::OsMachineId,
];

/// The native calls the Windows reader needs.
pub(super) trait WindowsSystem {
    /// The buffer `GetSystemFirmwareTable('RSMB')` returns.
    fn firmware_table(&self) -> Result<Zeroizing<Vec<u8>>, Unavailable>;
    /// The `VOLUME_DISK_EXTENTS` of the system volume (the returned bytes).
    fn volume_extents(&self) -> Result<Zeroizing<Vec<u8>>, Unavailable>;
    /// The `STORAGE_DEVICE_DESCRIPTOR` of `\\.\PhysicalDrive<disk>` (the
    /// returned bytes).
    fn disk_descriptor(&self, disk: u32) -> Result<Zeroizing<Vec<u8>>, Unavailable>;
    /// Every adapter `GetAdaptersAddresses` reports.
    fn adapters(&self) -> Result<Vec<AdapterInfo>, Unavailable>;
    /// `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.
    fn machine_guid(&self) -> Result<Zeroizing<String>, Unavailable>;
}

/// The Windows reader.
pub(super) struct WindowsReader<S>(pub(super) S);

impl<S: WindowsSystem> WindowsReader<S> {
    fn smbios_fields(&self) -> Result<smbios::Fields, Unavailable> {
        self.0.firmware_table().map(|raw| smbios::from_raw(&raw))
    }
}

impl<S: WindowsSystem> Reader for WindowsReader<S> {
    fn default_order(&self) -> &'static [Source] {
        WINDOWS_ORDER
    }

    fn read(&self, source: Source) -> Reading {
        match source {
            Source::SmbiosSystemUuid => self.smbios_fields()?.system_uuid,
            Source::SmbiosSerial => {
                let fields = self.smbios_fields()?;
                smbios_serial_chain(
                    || fields.system_serial.clone(),
                    || fields.board_serial.clone(),
                )
            }
            Source::BootDiskSerial => {
                let extents = self.0.volume_extents()?;
                let disk = windows_buffers::lowest_disk_number(&extents)?;
                let descriptor = self.0.disk_descriptor(disk)?;
                windows_buffers::descriptor_serial(&descriptor)
            }
            Source::PermanentMac => windows_buffers::select_mac(&self.0.adapters()?),
            Source::OsMachineId => windows_buffers::machine_guid(&self.0.machine_guid()?),
            Source::PlatformUuid => Err(Unavailable::NotOnThisPlatform),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const UUID_BYTES: [u8; 16] = [
        0x44, 0x45, 0x4c, 0x4c, 0x42, 0x00, 0x10, 0x35, 0x80, 0x39, 0xb7, 0xc0, 0x4f, 0x59, 0x4d,
        0x32,
    ];

    /// A raw SMBIOS 2.6 buffer: a type-1 structure with the given serial
    /// string, a type-2 structure with the given board serial, and the end.
    fn firmware(system_serial: &str, board_serial: &str) -> Vec<u8> {
        let mut table = vec![1, 0x1b, 0, 0, 0, 0, 0, 1];
        table.extend(UUID_BYTES);
        table.extend([0, 0, 0]);
        table.extend(system_serial.bytes());
        table.extend([0, 0]);
        table.extend([2, 0x08, 0, 0, 0, 0, 0, 1]);
        table.extend(board_serial.bytes());
        table.extend([0, 0]);
        table.extend([127, 4, 0, 0, 0, 0]);

        let mut raw = vec![0, 2, 6, 0];
        raw.extend((table.len() as u32).to_le_bytes());
        raw.extend(table);
        raw
    }

    /// Descriptor header (36 bytes) with `SerialNumberOffset` at 24, then the
    /// serial.
    fn descriptor(serial: &str) -> Vec<u8> {
        let mut buffer = vec![0u8; 36];
        buffer[24..28].copy_from_slice(&36u32.to_le_bytes());
        buffer.extend(serial.bytes());
        buffer.push(0);
        buffer
    }

    fn extents(disks: &[u32]) -> Vec<u8> {
        let mut buffer = (disks.len() as u32).to_le_bytes().to_vec();
        buffer.extend([0; 4]);
        for disk in disks {
            buffer.extend(disk.to_le_bytes());
            buffer.extend([0; 20]);
        }
        buffer
    }

    struct Fake {
        firmware: Result<Vec<u8>, Unavailable>,
        extents: Result<Vec<u8>, Unavailable>,
        descriptor_for: Cell<Option<u32>>,
        descriptor: Result<Vec<u8>, Unavailable>,
        adapters: Result<Vec<AdapterInfo>, Unavailable>,
        guid: Result<&'static str, Unavailable>,
    }

    impl Fake {
        fn healthy() -> Self {
            Self {
                firmware: Ok(firmware("SYS-1", "BRD-1")),
                extents: Ok(extents(&[7, 3])),
                descriptor_for: Cell::new(None),
                descriptor: Ok(descriptor("DISK-1")),
                adapters: Ok(vec![
                    AdapterInfo {
                        name: b"{B}".to_vec(),
                        if_type: 6,
                        address: Zeroizing::new(vec![2, 0, 0, 0, 0, 2]),
                    },
                    AdapterInfo {
                        name: b"{A}".to_vec(),
                        if_type: 71,
                        address: Zeroizing::new(vec![2, 0, 0, 0, 0, 1]),
                    },
                ]),
                guid: Ok("6A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9"),
            }
        }
    }

    impl WindowsSystem for Fake {
        fn firmware_table(&self) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
            self.firmware.clone().map(Zeroizing::new)
        }
        fn volume_extents(&self) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
            self.extents.clone().map(Zeroizing::new)
        }
        fn disk_descriptor(&self, disk: u32) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
            self.descriptor_for.set(Some(disk));
            self.descriptor.clone().map(Zeroizing::new)
        }
        fn adapters(&self) -> Result<Vec<AdapterInfo>, Unavailable> {
            self.adapters.clone()
        }
        fn machine_guid(&self) -> Result<Zeroizing<String>, Unavailable> {
            self.guid.map(|text| Zeroizing::new(text.to_owned()))
        }
    }

    fn read(fake: &Fake, source: Source) -> Result<String, Unavailable> {
        WindowsReader(fake)
            .read(source)
            .map(|value| value.to_string())
    }

    impl WindowsSystem for &Fake {
        fn firmware_table(&self) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
            (**self).firmware_table()
        }
        fn volume_extents(&self) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
            (**self).volume_extents()
        }
        fn disk_descriptor(&self, disk: u32) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
            (**self).disk_descriptor(disk)
        }
        fn adapters(&self) -> Result<Vec<AdapterInfo>, Unavailable> {
            (**self).adapters()
        }
        fn machine_guid(&self) -> Result<Zeroizing<String>, Unavailable> {
            (**self).machine_guid()
        }
    }

    #[test]
    fn every_windows_source_reads_through_its_buffer_format() {
        let fake = Fake::healthy();
        // SMBIOS 2.6: the first three UUID fields are little-endian.
        assert_eq!(
            read(&fake, Source::SmbiosSystemUuid).unwrap(),
            "4c4c4544-0042-3510-8039-b7c04f594d32"
        );
        assert_eq!(read(&fake, Source::SmbiosSerial).unwrap(), "SYS-1");
        assert_eq!(read(&fake, Source::BootDiskSerial).unwrap(), "DISK-1");
        assert_eq!(fake.descriptor_for.get(), Some(3), "the lowest disk number");
        // `{A}` sorts before `{B}`, whatever the adapter type.
        assert_eq!(
            read(&fake, Source::PermanentMac).unwrap(),
            "02:00:00:00:00:01"
        );
        assert_eq!(
            read(&fake, Source::OsMachineId).unwrap(),
            "6a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"
        );
        assert_eq!(
            read(&fake, Source::PlatformUuid).unwrap_err(),
            Unavailable::NotOnThisPlatform
        );
    }

    #[test]
    fn the_serial_chain_falls_back_to_the_baseboard_serial() {
        let mut fake = Fake::healthy();
        fake.firmware = Ok(firmware("To be filled by O.E.M.", "BRD-9"));
        assert_eq!(read(&fake, Source::SmbiosSerial).unwrap(), "BRD-9");

        fake.firmware = Ok(firmware("To be filled by O.E.M.", "Default string"));
        // Both unusable: the system serial's reason is reported.
        assert_eq!(
            read(&fake, Source::SmbiosSerial).unwrap_err(),
            Unavailable::Placeholder
        );
    }

    #[test]
    fn a_failed_native_call_is_the_reason_for_every_source_that_needs_it() {
        let mut fake = Fake::healthy();
        fake.firmware = Err(Unavailable::PermissionDenied);
        fake.extents = Err(Unavailable::IoError { os_code: Some(5) });
        fake.adapters = Err(Unavailable::Missing);
        fake.guid = Err(Unavailable::PermissionDenied);

        assert_eq!(
            read(&fake, Source::SmbiosSystemUuid).unwrap_err(),
            Unavailable::PermissionDenied
        );
        assert_eq!(
            read(&fake, Source::SmbiosSerial).unwrap_err(),
            Unavailable::PermissionDenied
        );
        assert_eq!(
            read(&fake, Source::BootDiskSerial).unwrap_err(),
            Unavailable::IoError { os_code: Some(5) }
        );
        assert_eq!(
            read(&fake, Source::PermanentMac).unwrap_err(),
            Unavailable::Missing
        );
        assert_eq!(
            read(&fake, Source::OsMachineId).unwrap_err(),
            Unavailable::PermissionDenied
        );
    }

    #[test]
    fn a_disk_without_a_serial_reads_as_missing() {
        let mut fake = Fake::healthy();
        fake.descriptor = Ok(vec![0u8; 36]);
        assert_eq!(
            read(&fake, Source::BootDiskSerial).unwrap_err(),
            Unavailable::Missing
        );
    }

    #[test]
    fn the_windows_order_ends_in_the_opt_in_source() {
        let order = WindowsReader(Fake::healthy()).default_order();
        assert_eq!(order.first(), Some(&Source::SmbiosSystemUuid));
        assert_eq!(order.last(), Some(&Source::OsMachineId));
        assert!(!order.contains(&Source::PlatformUuid));
    }

    #[test]
    fn no_adapters_at_all_reads_as_missing() {
        let mut fake = Fake::healthy();
        fake.adapters = Ok(vec![]);
        assert_eq!(
            read(&fake, Source::PermanentMac).unwrap_err(),
            Unavailable::Missing
        );
    }

    /// Raw values that every reader rejects, each carrying a recognisable
    /// marker. Whatever the failure path prints must not contain it.
    #[test]
    fn failure_paths_never_print_a_raw_value() {
        use crate::fingerprint::hardware::Detector;

        const MARK: &str = "SECRETMARK";
        let mut fake = Fake::healthy();
        // Control character inside the system and baseboard serials.
        fake.firmware = Ok(firmware(
            &format!("{MARK}\u{1}x"),
            &format!("{MARK}\u{7f}y"),
        ));
        // A disk serial with a non-ASCII byte.
        let mut disk = descriptor(MARK);
        let end = disk.len() - 1;
        disk.insert(end, 0xe9);
        fake.descriptor = Ok(disk);
        // An adapter whose address is the wrong length.
        fake.adapters = Ok(vec![AdapterInfo {
            name: MARK.as_bytes().to_vec(),
            if_type: 6,
            address: Zeroizing::new(MARK.as_bytes().to_vec()),
        }]);
        // A failing registry read.
        fake.guid = Err(Unavailable::IoError { os_code: Some(5) });
        let reader = WindowsReader(&fake);

        // The firmware's UUID is fine, so pin the sources whose raw values are bad.
        let detector = Detector::new("0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40")
            .unwrap()
            .sources([
                Source::SmbiosSerial,
                Source::BootDiskSerial,
                Source::PermanentMac,
                Source::OsMachineId,
            ])
            .allow_os_install_ids(true);
        let err = detector.detect_with(&reader).unwrap_err();
        for text in [
            format!("{err}"),
            format!("{err:?}"),
            format!("{detector:?}"),
        ] {
            assert!(!text.contains(MARK), "{text}");
        }
        assert!(std::error::Error::source(&err).is_none());
        assert!(err.to_string().contains("smbios-serial=missing"));
        assert!(err.to_string().contains("boot-disk-serial=missing"));
        assert!(err.to_string().contains("permanent-mac=missing"));
        assert!(err
            .to_string()
            .contains("os-machine-id=io-error (os error 5)"));
    }

    #[test]
    fn a_guid_with_a_nul_or_non_ascii_is_missing_not_truncated() {
        let mut fake = Fake::healthy();
        for bad in ["6a1b2c3d\u{0}ffff", "6a1b2c3d-\u{e9}", ""] {
            fake.guid = Ok(bad);
            assert_eq!(
                read(&fake, Source::OsMachineId).unwrap_err(),
                Unavailable::Missing,
                "{bad:?}"
            );
        }
    }
}
