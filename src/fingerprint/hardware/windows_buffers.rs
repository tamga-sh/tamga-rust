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

/// `MachineGuid` as text, normalised as a machine id.
pub(super) fn machine_guid(text: &Zeroizing<String>) -> Reading {
    normalise::machine_id(text.as_bytes()).and_then(gate)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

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
