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
    if data.len() % 2 != 0 {
        return Err(Unavailable::Missing);
    }
    let mut units: Zeroizing<Vec<u16>> = Zeroizing::new(
        data.chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect(),
    );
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
            if let Ok(serial) = descriptor_serial(&buffer) {
                prop_assert!(serial.bytes().all(|b| (0x20..=0x7e).contains(&b)));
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
