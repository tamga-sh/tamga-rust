//! The Windows buffer formats, parsed from plain bytes.
//!
//! The Win32 calls that fill these buffers live in `windows.rs`; everything
//! that interprets what came back lives here, so it runs (and is tested and
//! fuzzed) on every OS. Offsets and counts come from drivers, so every read is
//! bounds-checked and no size arithmetic can overflow.

use zeroize::Zeroizing;

use super::normalise;
use super::placeholder::gate;
use super::{Reading, Unavailable};

/// `STORAGE_DEVICE_DESCRIPTOR` has a 36-byte header; `SerialNumberOffset` is the
/// `u32` at byte 24.
const DESCRIPTOR_HEADER_LEN: usize = 36;
const SERIAL_OFFSET_AT: usize = 24;

/// `VOLUME_DISK_EXTENTS`: a `u32` count, 4 bytes of padding, then 24-byte
/// extents whose first `u32` is the disk number.
const EXTENTS_HEADER_LEN: u64 = 8;
const EXTENT_LEN: u64 = 24;

/// `IfType` of Ethernet and IEEE 802.11 adapters.
const IF_TYPE_ETHERNET: u32 = 6;
const IF_TYPE_IEEE80211: u32 = 71;

/// One adapter as `GetAdaptersAddresses` reports it.
///
/// No `Debug`: the address is a raw hardware value.
#[derive(Clone)]
pub(super) struct AdapterInfo {
    /// `AdapterName`, a GUID string, as raw bytes.
    pub(super) name: Vec<u8>,
    /// `IfType`.
    pub(super) if_type: u32,
    /// `PhysicalAddress`, trimmed to `PhysicalAddressLength` bytes.
    pub(super) address: Zeroizing<Vec<u8>>,
}

fn read_u32(buffer: &[u8], at: usize) -> Option<u32> {
    let bytes = buffer.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// The serial in the `STORAGE_DEVICE_DESCRIPTOR` that
/// `IOCTL_STORAGE_QUERY_PROPERTY` returned: the NUL-terminated string at
/// `SerialNumberOffset`, exactly as the driver gave it (an ATA serial with its
/// byte pairs swapped stays swapped), then normalised and placeholder-checked.
///
/// A buffer shorter than the header, an offset of 0, below the header or not
/// below the buffer's end, and a string with no NUL before the end are all
/// `missing`. The descriptor's own `Size` field is not consulted.
pub(super) fn descriptor_serial(buffer: &[u8]) -> Reading {
    if buffer.len() < DESCRIPTOR_HEADER_LEN {
        return Err(Unavailable::Missing);
    }
    let offset = read_u32(buffer, SERIAL_OFFSET_AT)
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or(Unavailable::Missing)?;
    if offset < DESCRIPTOR_HEADER_LEN || offset >= buffer.len() {
        return Err(Unavailable::Missing);
    }
    let tail = &buffer[offset..];
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Unavailable::Missing)?;
    normalise::serial(&tail[..end]).and_then(gate)
}

/// The lowest disk number among the extents of a `VOLUME_DISK_EXTENTS` buffer,
/// compared as an unsigned 32-bit value. A count of 0, or one that does not fit
/// in the buffer, is `missing`.
pub(super) fn lowest_disk_number(buffer: &[u8]) -> Result<u32, Unavailable> {
    let count = u64::from(read_u32(buffer, 0).ok_or(Unavailable::Missing)?);
    // u64 holds `8 + 24 * u32::MAX`, so this cannot overflow.
    let needed = EXTENTS_HEADER_LEN + EXTENT_LEN * count;
    if count == 0 || needed > buffer.len() as u64 {
        return Err(Unavailable::Missing);
    }
    (0..count)
        .filter_map(|index| {
            let at = usize::try_from(EXTENTS_HEADER_LEN + EXTENT_LEN * index).ok()?;
            read_u32(buffer, at)
        })
        .min()
        .ok_or(Unavailable::Missing)
}

/// The MAC of the adapter that sorts first by `AdapterName` (bytewise).
///
/// Only Ethernet and IEEE 802.11 adapters with a six-byte address that is
/// neither all-zero nor broadcast qualify. Virtual Ethernet adapters (Hyper-V,
/// VMware, TAP) report the same type as physical ones and can be selected;
/// that is why the source is `hardware-weak`. The adapter index is not used: it
/// is not stable across reboots.
pub(super) fn select_mac(adapters: &[AdapterInfo]) -> Reading {
    let chosen = adapters
        .iter()
        .filter(|adapter| matches!(adapter.if_type, IF_TYPE_ETHERNET | IF_TYPE_IEEE80211))
        .filter_map(|adapter| {
            let mac = normalise::mac_bytes(&adapter.address).ok()?;
            (!normalise::is_unowned_mac(&mac)).then_some((&adapter.name, mac))
        })
        .min_by(|(a, _), (b, _)| a.cmp(b));
    match chosen {
        Some((_, mac)) => gate(mac),
        None => Err(Unavailable::Missing),
    }
}

/// The text of a `REG_SZ` value: the first `size` bytes of `data`, as UTF-16LE.
///
/// A registry string is NUL-terminated, and may be stored without a terminator
/// or with several, so trailing NUL units are dropped. A NUL left *inside* the
/// text, an odd trailing byte, or text that is not valid UTF-16 is `missing`:
/// truncating at the first NUL would turn a corrupt value into a
/// plausible-looking shorter one.
pub(super) fn registry_string(data: &[u8], size: usize) -> Result<Zeroizing<String>, Unavailable> {
    let data = data.get(..size).ok_or(Unavailable::Missing)?;
    // Pairs of bytes; an odd trailing byte cannot be UTF-16.
    let (pairs, odd_tail) = data.as_chunks::<2>();
    if !odd_tail.is_empty() {
        return Err(Unavailable::Missing);
    }
    let mut units: Zeroizing<Vec<u16>> =
        Zeroizing::new(pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect());
    while units.last() == Some(&0) {
        units.pop();
    }
    if units.contains(&0) {
        return Err(Unavailable::Missing);
    }
    String::from_utf16(&units)
        .map(Zeroizing::new)
        .map_err(|_| Unavailable::Missing)
}

/// `MachineGuid` as text, normalised as a machine id.
pub(super) fn machine_guid(text: &Zeroizing<String>) -> Reading {
    normalise::machine_id(text.as_bytes()).and_then(gate)
}

// ── Decisions about the native calls, kept pure so they run on every OS ────

/// Win32 error numbers (`winerror.h`) the reader reacts to.
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_DATA: u32 = 232;
const ERROR_MORE_DATA: u32 = 234;

/// Upper bounds on what the OS may ask the reader to allocate. Real values are
/// a few KiB; the caps keep a misbehaving driver from steering an allocation.
pub(super) const MAX_SMBIOS_BYTES: usize = 1 << 20;
pub(super) const MAX_DESCRIPTOR_BYTES: usize = 1 << 16;
pub(super) const MAX_ADAPTER_BYTES: usize = 1 << 22;
pub(super) const MAX_VOLUME_EXTENTS: usize = 1024;

/// How the reader names a failed Win32 call: access denied, a missing file or
/// path, or any other error with its number.
pub(super) fn win32_reason(code: u32) -> Unavailable {
    match code {
        ERROR_ACCESS_DENIED => Unavailable::PermissionDenied,
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Unavailable::Missing,
        // A DWORD error number fits an i32 in practice, and a wrap would only
        // change which number is reported.
        other => Unavailable::IoError {
            os_code: Some(other as i32),
        },
    }
}

/// `size` if the firmware table may be that large, `missing` if it is above the
/// cap.
pub(super) fn firmware_size_within_cap(size: usize) -> Result<usize, Unavailable> {
    if size > MAX_SMBIOS_BYTES {
        Err(Unavailable::Missing)
    } else {
        Ok(size)
    }
}

/// After `GetSystemFirmwareTable` wrote into a buffer of `buffer_len` bytes:
/// `Some(size)` when the table grew in between and the call must be repeated
/// with that size, `None` when the buffer holds the table.
pub(super) fn firmware_size_to_retry(written: usize, buffer_len: usize) -> Option<usize> {
    (written > buffer_len).then_some(written)
}

/// The extent capacity to retry with after `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`
/// failed with `code`. Only `ERROR_MORE_DATA` can be retried, and only to a
/// larger, bounded count (the header carries the count even on that error).
pub(super) fn extents_capacity_after_failure(
    code: u32,
    count_in_header: usize,
    capacity: usize,
) -> Result<usize, Unavailable> {
    if code != ERROR_MORE_DATA {
        return Err(win32_reason(code));
    }
    if count_in_header <= capacity || count_in_header > MAX_VOLUME_EXTENTS {
        return Err(Unavailable::Missing);
    }
    Ok(count_in_header)
}

/// The count at the start of a returned `VOLUME_DISK_EXTENTS` buffer, `0` when
/// the buffer is too short to hold one.
pub(super) fn extent_count_in_header(buffer: &[u8]) -> usize {
    read_u32(buffer, 0).map_or(0, |count| usize::try_from(count).unwrap_or(0))
}

/// After a successful descriptor query: a larger capacity to ask again with
/// when the descriptor's own `Size` (the `u32` at byte 4) says the driver
/// wanted more than the buffer held, so a serial near the end is not lost.
pub(super) fn descriptor_capacity_after_success(buffer: &[u8], capacity: usize) -> Option<usize> {
    let wanted = read_u32(buffer, 4).and_then(|size| usize::try_from(size).ok())?;
    (wanted > capacity && wanted <= MAX_DESCRIPTOR_BYTES).then_some(wanted)
}

/// The capacity to retry a failed descriptor query with: doubled after
/// `ERROR_INSUFFICIENT_BUFFER` or `ERROR_MORE_DATA` while under the cap,
/// otherwise the failure.
pub(super) fn descriptor_capacity_after_failure(
    code: u32,
    capacity: usize,
) -> Result<usize, Unavailable> {
    let retryable = code == ERROR_INSUFFICIENT_BUFFER || code == ERROR_MORE_DATA;
    if retryable && capacity < MAX_DESCRIPTOR_BYTES {
        Ok(capacity * 2)
    } else {
        Err(win32_reason(code))
    }
}

/// What `GetAdaptersAddresses` returning `code` means.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AdapterStep {
    /// The list is in the buffer.
    Done,
    /// There are no adapters at all: nothing to select, not an I/O failure.
    Empty,
    /// The buffer was too small; retry with this many bytes.
    Retry(usize),
}

/// Classifies a `GetAdaptersAddresses` result. `required` is the size the call
/// wrote back; a request above the cap is `missing`.
pub(super) fn adapter_step(code: u32, required: usize) -> Result<AdapterStep, Unavailable> {
    match code {
        0 => Ok(AdapterStep::Done),
        ERROR_NO_DATA => Ok(AdapterStep::Empty),
        ERROR_BUFFER_OVERFLOW if required <= MAX_ADAPTER_BYTES => Ok(AdapterStep::Retry(required)),
        ERROR_BUFFER_OVERFLOW => Err(Unavailable::Missing),
        other => Err(win32_reason(other)),
    }
}

/// `X:` from the first `written` UTF-16 units of the Windows directory path
/// (`C:\Windows`). A UNC path or one that did not fit has no boot volume this
/// reader can open.
pub(super) fn system_drive_from(units: &[u16], written: usize) -> Result<String, Unavailable> {
    if written == 0 || written >= units.len() {
        return Err(Unavailable::Missing);
    }
    match (units.first().map(|u| u8::try_from(*u)), units.get(1)) {
        (Some(Ok(letter)), Some(colon))
            if *colon == u16::from(b':') && letter.is_ascii_alphabetic() =>
        {
            Ok(format!("{}:", char::from(letter)))
        }
        _ => Err(Unavailable::Missing),
    }
}

/// Whether `size` bytes at `address` lie inside `base..end` and are aligned.
pub(super) fn region_fits(
    address: usize,
    size: usize,
    base: usize,
    end: usize,
    align: usize,
) -> bool {
    address.is_multiple_of(align)
        && address >= base
        && address.checked_add(size).is_some_and(|last| last <= end)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn utf16(text: &str, terminators: usize) -> Vec<u8> {
        text.encode_utf16()
            .chain(std::iter::repeat_n(0u16, terminators))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn a_registry_string_drops_trailing_terminators_only() {
        for terminators in 0..3 {
            let data = utf16("abc-123", terminators);
            let text = registry_string(&data, data.len()).unwrap();
            assert_eq!(text.as_str(), "abc-123");
        }
        // The reported size, not the buffer length, bounds the read.
        let mut data = utf16("abc", 1);
        data.extend(utf16("tail", 1));
        assert_eq!(registry_string(&data, 8).unwrap().as_str(), "abc");
    }

    #[test]
    fn a_registry_string_with_an_embedded_nul_is_missing_not_truncated() {
        let mut data = utf16("abc", 1);
        data.extend(utf16("def", 1));
        assert_eq!(
            registry_string(&data, data.len()).unwrap_err(),
            Unavailable::Missing
        );
    }

    #[test]
    fn a_registry_string_that_is_not_valid_text_is_missing() {
        // A lone surrogate is not valid UTF-16.
        let lone_surrogate = 0xd800u16.to_le_bytes().to_vec();
        assert_eq!(
            registry_string(&lone_surrogate, 2).unwrap_err(),
            Unavailable::Missing
        );
        // An odd number of bytes cannot be UTF-16.
        assert_eq!(
            registry_string(&[0x41, 0, 0x42], 3).unwrap_err(),
            Unavailable::Missing
        );
        // A size beyond the buffer is a lie from the OS.
        assert_eq!(
            registry_string(&[0x41, 0], 9).unwrap_err(),
            Unavailable::Missing
        );
        // An empty value has nothing to use.
        let empty = utf16("", 1);
        assert_eq!(
            machine_guid(&registry_string(&empty, empty.len()).unwrap()).unwrap_err(),
            Unavailable::Missing
        );
    }

    #[test]
    fn a_guid_with_a_non_ascii_character_is_missing() {
        let data = utf16("6a1b2c3d-\u{00e9}", 1);
        let text = registry_string(&data, data.len()).unwrap();
        assert_eq!(machine_guid(&text).unwrap_err(), Unavailable::Missing);
    }

    #[test]
    fn win32_errors_are_named_by_what_the_caller_can_do() {
        assert_eq!(win32_reason(5), Unavailable::PermissionDenied);
        assert_eq!(win32_reason(2), Unavailable::Missing);
        assert_eq!(win32_reason(3), Unavailable::Missing);
        assert_eq!(
            win32_reason(1167),
            Unavailable::IoError {
                os_code: Some(1167)
            }
        );
    }

    /// An offset that points back into the 36-byte header is `missing` even when
    /// the bytes there are a perfectly good printable string: reading the header
    /// as if it were the serial would return driver fields as an identifier. The
    /// shared vectors only reach this rule through a NUL byte, so a mutated bound
    /// (`< 24` instead of `< 36`) would survive them; this pins it with text.
    #[test]
    fn an_offset_inside_the_header_is_missing_even_when_text_is_there() {
        for offset in [4u32, 24, 28, 30, 33, 35] {
            let mut buffer = vec![0u8; 48];
            // Printable text at `offset`, NUL-terminated, entirely inside the
            // buffer and (for offsets past the offset field itself) not
            // overwritten by it.
            let at = usize::try_from(offset).unwrap();
            buffer[at..at + 4].copy_from_slice(b"ABC\0");
            buffer[24..28].copy_from_slice(&offset.to_le_bytes());
            if at < 28 {
                // The offset field overlaps the text; make the field itself
                // the only bytes that matter by also placing text after it.
                buffer[28..32].copy_from_slice(b"XYZ\0");
            }
            assert_eq!(
                descriptor_serial(&buffer).unwrap_err(),
                Unavailable::Missing,
                "offset {offset}"
            );
        }
        // The first offset past the header reads normally.
        let mut buffer = vec![0u8; 48];
        buffer[24..28].copy_from_slice(&36u32.to_le_bytes());
        buffer[36..40].copy_from_slice(b"ABC\0");
        assert_eq!(descriptor_serial(&buffer).unwrap().as_str(), "ABC");
    }

    #[test]
    fn a_firmware_table_above_the_cap_is_missing() {
        assert_eq!(
            firmware_size_within_cap(MAX_SMBIOS_BYTES),
            Ok(MAX_SMBIOS_BYTES)
        );
        assert_eq!(
            firmware_size_within_cap(MAX_SMBIOS_BYTES + 1),
            Err(Unavailable::Missing)
        );
    }

    #[test]
    fn a_grown_firmware_table_asks_for_its_new_size() {
        assert_eq!(firmware_size_to_retry(100, 100), None);
        assert_eq!(firmware_size_to_retry(60, 100), None);
        assert_eq!(firmware_size_to_retry(101, 100), Some(101));
    }

    #[test]
    fn extents_grow_only_on_more_data_and_only_within_bounds() {
        assert_eq!(extents_capacity_after_failure(234, 12, 8), Ok(12));
        assert_eq!(
            extents_capacity_after_failure(234, 8, 8),
            Err(Unavailable::Missing)
        );
        assert_eq!(
            extents_capacity_after_failure(234, 1025, 8),
            Err(Unavailable::Missing)
        );
        assert_eq!(
            extents_capacity_after_failure(5, 12, 8),
            Err(Unavailable::PermissionDenied)
        );
        assert_eq!(extent_count_in_header(&[3, 0, 0, 0, 9]), 3);
        assert_eq!(extent_count_in_header(&[3, 0]), 0);
    }

    #[test]
    fn a_descriptor_grows_by_its_own_size_or_by_doubling_within_the_cap() {
        let mut buffer = vec![0u8; 8];
        buffer[4..8].copy_from_slice(&2048u32.to_le_bytes());
        assert_eq!(descriptor_capacity_after_success(&buffer, 1024), Some(2048));
        assert_eq!(descriptor_capacity_after_success(&buffer, 2048), None);
        buffer[4..8].copy_from_slice(&(1u32 << 20).to_le_bytes());
        assert_eq!(descriptor_capacity_after_success(&buffer, 1024), None);
        assert_eq!(descriptor_capacity_after_success(&[0; 3], 1024), None);

        assert_eq!(descriptor_capacity_after_failure(122, 1024), Ok(2048));
        assert_eq!(descriptor_capacity_after_failure(234, 1024), Ok(2048));
        assert_eq!(
            descriptor_capacity_after_failure(122, MAX_DESCRIPTOR_BYTES),
            Err(Unavailable::IoError { os_code: Some(122) })
        );
        assert_eq!(
            descriptor_capacity_after_failure(5, 1024),
            Err(Unavailable::PermissionDenied)
        );
    }

    #[test]
    fn adapter_results_classify_into_done_empty_retry_or_failure() {
        assert_eq!(adapter_step(0, 0), Ok(AdapterStep::Done));
        assert_eq!(adapter_step(232, 0), Ok(AdapterStep::Empty));
        assert_eq!(adapter_step(111, 20_000), Ok(AdapterStep::Retry(20_000)));
        assert_eq!(
            adapter_step(111, MAX_ADAPTER_BYTES + 1),
            Err(Unavailable::Missing)
        );
        assert_eq!(
            adapter_step(87, 0),
            Err(Unavailable::IoError { os_code: Some(87) })
        );
    }

    #[test]
    fn the_system_drive_comes_from_a_drive_lettered_path_only() {
        let path = |text: &str| {
            let mut units = [0u16; 16];
            for (slot, unit) in units.iter_mut().zip(text.encode_utf16()) {
                *slot = unit;
            }
            (units, text.encode_utf16().count())
        };
        let (units, written) = path("C:\\Windows");
        assert_eq!(system_drive_from(&units, written).as_deref(), Ok("C:"));
        let (units, written) = path("\\\\server\\share");
        assert_eq!(
            system_drive_from(&units, written),
            Err(Unavailable::Missing)
        );
        let (units, written) = path("1:\\Windows");
        assert_eq!(
            system_drive_from(&units, written),
            Err(Unavailable::Missing)
        );
        let (units, _) = path("C:\\Windows");
        assert_eq!(system_drive_from(&units, 0), Err(Unavailable::Missing));
        assert_eq!(
            system_drive_from(&units, units.len()),
            Err(Unavailable::Missing)
        );
        assert_eq!(
            system_drive_from(&[0x00e9, 0x3a, 0], 2),
            Err(Unavailable::Missing)
        );
    }

    #[test]
    fn a_region_must_lie_inside_the_buffer_and_be_aligned() {
        assert!(region_fits(1000, 16, 1000, 1016, 8));
        assert!(!region_fits(1000, 17, 1000, 1016, 8));
        assert!(!region_fits(992, 16, 1000, 1016, 8));
        assert!(!region_fits(1001, 8, 1000, 1016, 8));
        assert!(!region_fits(usize::MAX - 7, 16, 0, usize::MAX, 1));
    }

    #[test]
    fn no_adapters_at_all_is_missing() {
        assert_eq!(select_mac(&[]).unwrap_err(), Unavailable::Missing);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn a_registry_buffer_never_panics_and_never_carries_a_nul(
            data in proptest::collection::vec(any::<u8>(), 0..64),
            size in 0usize..80,
        ) {
            if let Ok(text) = registry_string(&data, size) {
                prop_assert!(!text.contains('\0'));
            }
        }

        #[test]
        fn a_descriptor_buffer_never_panics_and_yields_printable_text(
            buffer in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            prop_assert!(descriptor_serial(&buffer)
                .map_or(true, |serial| serial.bytes().all(|b| (0x20..=0x7e).contains(&b))));
        }

        #[test]
        fn a_well_formed_descriptor_yields_its_serial(
            serial in "[A-Za-z0-9][A-Za-z0-9 ._-]{0,30}[A-Za-z0-9]",
            padding in 0usize..8,
        ) {
            let mut buffer = vec![0u8; 36 + padding];
            let offset = u32::try_from(36 + padding).unwrap();
            buffer[24..28].copy_from_slice(&offset.to_le_bytes());
            buffer.extend(serial.bytes());
            buffer.push(0);
            if let Ok(found) = descriptor_serial(&buffer) {
                prop_assert_eq!(found.as_str(), serial.trim());
            }
        }

        #[test]
        fn an_extents_buffer_never_panics_and_only_counts_extents_that_fit(
            buffer in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            if lowest_disk_number(&buffer).is_ok() {
                let count = u64::from(u32::from_le_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]));
                prop_assert!(count >= 1 && 8 + 24 * count <= buffer.len() as u64);
            }
        }

        #[test]
        fn adapter_selection_never_panics_and_returns_a_six_byte_mac(
            adapters in proptest::collection::vec(
                (
                    proptest::collection::vec(any::<u8>(), 0..12),
                    prop_oneof![Just(6u32), Just(71), any::<u32>()],
                    proptest::collection::vec(any::<u8>(), 0..10),
                ),
                0..6,
            ),
        ) {
            let adapters: Vec<AdapterInfo> = adapters
                .into_iter()
                .map(|(name, if_type, address)| AdapterInfo {
                    name,
                    if_type,
                    address: Zeroizing::new(address),
                })
                .collect();
            if let Ok(mac) = select_mac(&adapters) {
                prop_assert_eq!(mac.len(), 17);
            }
        }
    }
}
