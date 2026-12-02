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

/// One round of a native call that may need a bigger buffer.
///
/// `Debug` and comparison exist for the tests only: the payload can be a raw
/// descriptor or firmware table, which has no business in a `{:?}`.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) enum Attempt<T> {
    /// The call produced its result.
    Done(T),
    /// The buffer was too small: call again with this size (or capacity).
    Retry(usize),
    /// The call failed for good.
    Fail(Unavailable),
}

impl<T> Attempt<T> {
    /// Transforms a finished result and leaves a retry or a failure as is.
    pub(super) fn map<U>(self, convert: impl FnOnce(T) -> U) -> Attempt<U> {
        match self {
            Attempt::Done(value) => Attempt::Done(convert(value)),
            Attempt::Retry(size) => Attempt::Retry(size),
            Attempt::Fail(reason) => Attempt::Fail(reason),
        }
    }

    fn from_size(result: Result<usize, Unavailable>) -> Self {
        result.map_or_else(Attempt::Fail, Attempt::Retry)
    }
}

/// Runs `attempt` with a size, growing it as the attempts ask, for at most
/// `rounds` rounds. Running out of rounds means the answer kept changing
/// between calls, which is `missing`.
pub(super) fn with_growth<T>(
    first: usize,
    rounds: usize,
    mut attempt: impl FnMut(usize) -> Attempt<T>,
) -> Result<T, Unavailable> {
    let mut size = first;
    for _ in 0..rounds {
        match attempt(size) {
            Attempt::Done(value) => return Ok(value),
            Attempt::Retry(larger) => size = larger,
            Attempt::Fail(reason) => return Err(reason),
        }
    }
    Err(Unavailable::Missing)
}

/// The first `returned` bytes of `bytes` (what the OS reported writing),
/// clamped to the buffer, copied into a wiped-on-drop `Vec`.
pub(super) fn returned_bytes(bytes: &[u8], returned: u32) -> Zeroizing<Vec<u8>> {
    let used = usize::try_from(returned).map_or(bytes.len(), |count| count.min(bytes.len()));
    Zeroizing::new(bytes[..used].to_vec())
}

/// The size-only `GetSystemFirmwareTable` call: `0` is a failure named by the
/// error `code` read straight after it, and a size over the cap is `missing`.
pub(super) fn firmware_first_size(needed: usize, code: u32) -> Result<usize, Unavailable> {
    if needed == 0 {
        Err(win32_reason(code))
    } else {
        firmware_size_within_cap(needed)
    }
}

/// One `GetSystemFirmwareTable` fill of `buffer`: `0` bytes written is a
/// failure, more than the buffer held means the table grew (retry with the new
/// size), anything else is the table, cut to what was written.
pub(super) fn firmware_attempt(
    written: usize,
    code: u32,
    mut buffer: Zeroizing<Vec<u8>>,
) -> Attempt<Zeroizing<Vec<u8>>> {
    if written == 0 {
        return Attempt::Fail(win32_reason(code));
    }
    if let Some(larger) = firmware_size_to_retry(written, buffer.len()) {
        return Attempt::from_size(firmware_size_within_cap(larger));
    }
    buffer.truncate(written);
    Attempt::Done(buffer)
}

/// One `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` round: `ok` is the call's
/// success, `code` the error read straight after it, `bytes` the output buffer
/// and `returned` the byte count the call reported.
pub(super) fn extents_attempt(
    ok: bool,
    code: u32,
    bytes: &[u8],
    returned: u32,
    capacity: usize,
) -> Attempt<Zeroizing<Vec<u8>>> {
    if ok {
        return Attempt::Done(returned_bytes(bytes, returned));
    }
    Attempt::from_size(extents_capacity_after_failure(
        code,
        extent_count_in_header(bytes),
        capacity,
    ))
}

/// One `IOCTL_STORAGE_QUERY_PROPERTY` round, with the same inputs as
/// [`extents_attempt`]. A success whose descriptor says it wanted more room is
/// retried with that room.
pub(super) fn descriptor_attempt(
    ok: bool,
    code: u32,
    bytes: &[u8],
    returned: u32,
    capacity: usize,
) -> Attempt<Zeroizing<Vec<u8>>> {
    if !ok {
        return Attempt::from_size(descriptor_capacity_after_failure(code, capacity));
    }
    descriptor_capacity_after_success(bytes, capacity).map_or_else(
        || Attempt::Done(returned_bytes(bytes, returned)),
        Attempt::Retry,
    )
}

/// One `GetAdaptersAddresses` round. `Done(true)` means the list is in the
/// buffer, `Done(false)` that there are no adapters at all.
pub(super) fn adapter_attempt(status: u32, required: usize) -> Attempt<bool> {
    match adapter_step(status, required) {
        Ok(AdapterStep::Done) => Attempt::Done(true),
        Ok(AdapterStep::Empty) => Attempt::Done(false),
        Ok(AdapterStep::Retry(size)) => Attempt::Retry(size),
        Err(reason) => Attempt::Fail(reason),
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

/// Test oracle for [`descriptor_serial`]. Written separately from it, straight
/// from the contract text, so the two can be compared on any input.
#[cfg(test)]
/// The NUL-terminated string at
/// `SerialNumberOffset`, which is `missing` when the offset is below the
/// 36-byte header or not inside the buffer or the string has no NUL; then
/// trimmed of ASCII whitespace, `missing` when blank or when any byte is
/// outside `0x20`-`0x7E`, and a placeholder when it is on the filler list.
pub(super) fn contract_serial(descriptor: &[u8]) -> Result<String, Unavailable> {
    const FILLERS: [&str; 13] = [
        "none",
        "not specified",
        "not settable",
        "not applicable",
        "n/a",
        "default string",
        "to be filled by o.e.m.",
        "system serial number",
        "chassis serial number",
        "base board serial number",
        "0",
        "123456789",
        "0123456789",
    ];
    let offset = descriptor
        .get(24..28)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .and_then(|offset| usize::try_from(offset).ok())
        .filter(|offset| *offset >= 36 && *offset < descriptor.len())
        .ok_or(Unavailable::Missing)?;
    let tail = &descriptor[offset..];
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Unavailable::Missing)?;
    let text = &tail[..end];
    let is_space = |byte: &u8| matches!(*byte, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c);
    let start = text
        .iter()
        .position(|b| !is_space(b))
        .ok_or(Unavailable::Missing)?;
    let last = text
        .iter()
        .rposition(|b| !is_space(b))
        .ok_or(Unavailable::Missing)?;
    let trimmed = &text[start..=last];
    if !trimmed.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        return Err(Unavailable::Missing);
    }
    let serial = String::from_utf8(trimmed.to_vec()).map_err(|_| Unavailable::Missing)?;
    let one_repeated_character = serial.bytes().all(|byte| byte == trimmed[0]);
    let filler = FILLERS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(&serial));
    if one_repeated_character || filler {
        return Err(Unavailable::Placeholder);
    }
    Ok(serial)
}

/// What the Windows smoke test learned by calling the system volume and disk
/// queries itself: the descriptor, or the reason one of those calls failed.
#[cfg(test)]
pub(super) type Acquired = Result<Zeroizing<Vec<u8>>, Unavailable>;

/// Whether a boot-disk reading agrees with what the oracle derives from the
/// descriptor `acquired` independently. When the volume or the disk legitimately
/// cannot be queried, the reader must report that same reason; otherwise it must
/// return exactly the serial (or the missing or placeholder verdict) that
/// [`contract_serial`] derives.
#[cfg(test)]
pub(super) fn oracle_agrees(acquired: &Acquired, read: &Reading) -> bool {
    match (acquired, read) {
        (Err(why), Err(got)) => why == got,
        (Ok(descriptor), Ok(got)) => {
            contract_serial(descriptor).is_ok_and(|want| want.as_str() == got.as_str())
        }
        (Ok(descriptor), Err(got)) => contract_serial(descriptor).is_err_and(|want| want == *got),
        (Err(_), Ok(_)) => false,
    }
}

/// The fingerprint the oracle expects for `acquired`: the hash of the serial it
/// derives, or `None` when the descriptor has no usable serial.
#[cfg(test)]
pub(super) fn oracle_fingerprint(acquired: &Acquired, namespace: &str) -> Option<String> {
    let serial = contract_serial(acquired.as_ref().ok()?).ok()?;
    super::hash(namespace, super::Source::BootDiskSerial, &serial).ok()
}

/// Whether the descriptor's own `Size` fits in the bytes that were returned: a
/// larger `Size` means the acquisition cut the descriptor short, which would
/// make the serial look absent. A buffer too short to hold a `Size` is fine
/// here (the oracle judges it as missing). Only numbers are compared.
#[cfg(test)]
pub(super) fn size_fits_returned(acquired: &Acquired) -> bool {
    acquired.as_ref().map_or(true, |descriptor| {
        read_u32(descriptor, 4)
            .and_then(|size| usize::try_from(size).ok())
            .is_none_or(|size| size <= descriptor.len())
    })
}

/// Numbers only, safe to print: the returned length and the header fields, or
/// the reason a query failed.
#[cfg(test)]
pub(super) fn describe(acquired: &Acquired) -> String {
    match acquired {
        Err(why) => format!("query failed: {why}"),
        Ok(descriptor) => format!(
            "returned={} bytes, Size={:?}, SerialNumberOffset={:?}, BusType={:?}",
            descriptor.len(),
            read_u32(descriptor, 4),
            read_u32(descriptor, 24),
            read_u32(descriptor, 28),
        ),
    }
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

    /// A descriptor with `text` as the serial string at `offset` (bytes between
    /// the header and the offset stay zero).
    fn descriptor_with(offset: u32, text: &[u8]) -> Vec<u8> {
        let at = usize::try_from(offset).unwrap();
        let mut buffer = vec![0u8; at.max(36)];
        buffer[24..28].copy_from_slice(&offset.to_le_bytes());
        buffer.extend_from_slice(text);
        buffer
    }

    /// The oracle and the production parser agree on every contract shape.
    #[test]
    fn the_descriptor_parser_agrees_with_the_contract_oracle_on_every_shape() {
        let nul = |text: &[u8]| {
            let mut bytes = text.to_vec();
            bytes.push(0);
            bytes
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("plain serial", descriptor_with(36, &nul(b"WD-WX1234"))),
            (
                "surrounding whitespace",
                descriptor_with(36, &nul(b" \t SN 1 \r\n")),
            ),
            (
                "blank after trimming",
                descriptor_with(36, &nul(b" \t\r\n")),
            ),
            ("empty string", descriptor_with(36, &nul(b""))),
            (
                "no NUL before the end",
                descriptor_with(36, b"UNTERMINATED"),
            ),
            ("control byte", descriptor_with(36, &nul(b"AB\x01CD"))),
            ("DEL byte", descriptor_with(36, &nul(b"AB\x7fCD"))),
            ("non-ASCII byte", descriptor_with(36, &nul(b"AB\xe9CD"))),
            (
                "filler string",
                descriptor_with(36, &nul(b"To Be Filled By O.E.M.")),
            ),
            ("filler digits", descriptor_with(36, &nul(b"0123456789"))),
            (
                "one repeated character",
                descriptor_with(36, &nul(b"AAAAAAAA")),
            ),
            ("single character", descriptor_with(36, &nul(b"X"))),
            (
                "two-character unit is real",
                descriptor_with(36, &nul(b"abab")),
            ),
            ("offset 0", descriptor_with(0, &nul(b"SN"))),
            ("offset below the header", descriptor_with(30, &nul(b"SN"))),
            ("offset at the buffer end", {
                let mut buffer = descriptor_with(36, &nul(b"SN"));
                let len = u32::try_from(buffer.len()).unwrap();
                buffer[24..28].copy_from_slice(&len.to_le_bytes());
                buffer
            }),
            ("offset past the buffer", {
                let mut buffer = descriptor_with(36, &nul(b"SN"));
                buffer[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
                buffer
            }),
            ("buffer shorter than the header", vec![0u8; 20]),
            ("empty buffer", vec![]),
        ];
        for (name, buffer) in cases {
            let production = descriptor_serial(&buffer).map(|serial| serial.to_string());
            let oracle = contract_serial(&buffer);
            assert_eq!(production, oracle, "{name}");
        }
        // The shapes really are distinct outcomes, not all one reason.
        let outcomes: Vec<_> = [
            descriptor_with(36, &[b'S', b'N', 0]),
            descriptor_with(36, b"x"),
            descriptor_with(36, &[b'Z', b'Z', b'Z', 0]),
        ]
        .iter()
        .map(|buffer| contract_serial(buffer).map_err(Unavailable::code))
        .collect();
        assert_eq!(
            outcomes,
            [Ok("SN".to_owned()), Err("missing"), Err("placeholder")]
        );
    }

    #[test]
    fn the_oracle_checks_cover_failed_queries_and_every_descriptor_shape() {
        let nul = |text: &[u8]| {
            let mut bytes = text.to_vec();
            bytes.push(0);
            bytes
        };
        let ok = |buffer: Vec<u8>| -> Acquired { Ok(Zeroizing::new(buffer)) };
        let good = ok(descriptor_with(36, &nul(b"WD-WX1234")));
        let no_serial = ok(descriptor_with(0, &nul(b"WD-WX1234")));
        let filler = ok(descriptor_with(36, &nul(b"Default string")));
        let denied: Acquired = Err(Unavailable::PermissionDenied);

        let reading = |text: &str| -> Reading { Ok(Zeroizing::new(text.to_owned())) };
        // A serial the descriptor holds is the only acceptable reading.
        assert!(oracle_agrees(&good, &reading("WD-WX1234")));
        assert!(!oracle_agrees(&good, &reading("OTHER")));
        assert!(!oracle_agrees(&good, &Err(Unavailable::Missing)));
        // No serial, or a filler: the matching reason, nothing else.
        assert!(oracle_agrees(&no_serial, &Err(Unavailable::Missing)));
        assert!(!oracle_agrees(&no_serial, &Err(Unavailable::Placeholder)));
        assert!(!oracle_agrees(&no_serial, &reading("WD-WX1234")));
        assert!(oracle_agrees(&filler, &Err(Unavailable::Placeholder)));
        // A query that failed must be reported with its own reason, never as a value.
        assert!(oracle_agrees(&denied, &Err(Unavailable::PermissionDenied)));
        assert!(!oracle_agrees(&denied, &Err(Unavailable::Missing)));
        assert!(!oracle_agrees(&denied, &reading("WD-WX1234")));

        // The expected fingerprint is the hash of the serial, absent otherwise.
        let ns = "0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40";
        let want = super::super::hash(ns, super::super::Source::BootDiskSerial, "WD-WX1234").ok();
        assert_eq!(oracle_fingerprint(&good, ns), want);
        assert!(want.is_some());
        assert_eq!(oracle_fingerprint(&no_serial, ns), None);
        assert_eq!(oracle_fingerprint(&filler, ns), None);
        assert_eq!(oracle_fingerprint(&denied, ns), None);
    }

    #[test]
    fn a_descriptor_cut_shorter_than_its_own_size_is_caught() {
        let mut buffer = vec![0u8; 40];
        buffer[4..8].copy_from_slice(&40u32.to_le_bytes());
        assert!(size_fits_returned(&Ok(Zeroizing::new(buffer.clone()))));
        buffer[4..8].copy_from_slice(&41u32.to_le_bytes());
        assert!(!size_fits_returned(&Ok(Zeroizing::new(buffer))));
        // A buffer too short to hold a Size, and a failed query, are not this check's concern.
        assert!(size_fits_returned(&Ok(Zeroizing::new(vec![0u8; 3]))));
        assert!(size_fits_returned(&Err(Unavailable::Missing)));
    }

    #[test]
    fn the_descriptor_summary_prints_numbers_and_reasons_only() {
        let mut buffer = vec![0u8; 48];
        buffer[4..8].copy_from_slice(&48u32.to_le_bytes());
        buffer[24..28].copy_from_slice(&36u32.to_le_bytes());
        buffer[28..32].copy_from_slice(&11u32.to_le_bytes());
        buffer[36..42].copy_from_slice(b"SECRET");
        let shown = describe(&Ok(Zeroizing::new(buffer)));
        assert_eq!(
            shown,
            "returned=48 bytes, Size=Some(48), SerialNumberOffset=Some(36), BusType=Some(11)"
        );
        assert!(!shown.contains("SECRET"));
        assert_eq!(
            describe(&Err(Unavailable::PermissionDenied)),
            "query failed: permission-denied"
        );
        assert!(describe(&Ok(Zeroizing::new(vec![]))).contains("Size=None"));
    }

    /// The descriptor the OS reported is only the first `returned` bytes of the
    /// buffer it was given; the rest is the zeroed allocation. A string that is
    /// not terminated inside the returned bytes must stay unterminated: if the
    /// whole buffer were handed on, the zero tail would supply the NUL and a
    /// truncated serial would look valid.
    #[test]
    fn a_zero_tail_after_the_returned_bytes_never_terminates_the_serial() {
        let mut buffer = vec![0u8; 96];
        buffer[24..28].copy_from_slice(&36u32.to_le_bytes());
        buffer[36..42].copy_from_slice(b"ABCDEF");
        // The OS reported 42 bytes: the string ends there, with no NUL.
        let serial_from = |returned: u32| {
            descriptor_attempt(true, 0, &buffer, returned, 4096)
                .map(|bytes| descriptor_serial(&bytes).map(|serial| serial.to_string()))
        };
        assert_eq!(serial_from(42), Attempt::Done(Err(Unavailable::Missing)));
        // With the NUL inside the returned bytes the same string is the serial.
        assert_eq!(serial_from(43), Attempt::Done(Ok("ABCDEF".to_owned())));
        // The same holds for the volume extents buffer.
        assert_eq!(
            extents_attempt(true, 0, &buffer, 42, 8).map(|bytes| bytes.len()),
            Attempt::Done(42)
        );
    }

    /// Each cap is inclusive: a request exactly at the limit is allowed and one
    /// byte (or extent) over it is refused.
    #[test]
    fn every_cap_is_exact_at_its_boundary() {
        assert_eq!(
            extents_capacity_after_failure(234, MAX_VOLUME_EXTENTS, 8),
            Ok(MAX_VOLUME_EXTENTS)
        );
        assert_eq!(
            extents_capacity_after_failure(234, MAX_VOLUME_EXTENTS + 1, 8),
            Err(Unavailable::Missing)
        );
        assert_eq!(
            adapter_step(111, MAX_ADAPTER_BYTES),
            Ok(AdapterStep::Retry(MAX_ADAPTER_BYTES))
        );
        assert_eq!(
            adapter_step(111, MAX_ADAPTER_BYTES + 1),
            Err(Unavailable::Missing)
        );
        let mut size = vec![0u8; 8];
        size[4..8].copy_from_slice(&u32::try_from(MAX_DESCRIPTOR_BYTES).unwrap().to_le_bytes());
        assert_eq!(
            descriptor_capacity_after_success(&size, 1024),
            Some(MAX_DESCRIPTOR_BYTES)
        );
        size[4..8].copy_from_slice(
            &u32::try_from(MAX_DESCRIPTOR_BYTES + 1)
                .unwrap()
                .to_le_bytes(),
        );
        assert_eq!(descriptor_capacity_after_success(&size, 1024), None);
        assert_eq!(
            descriptor_capacity_after_failure(122, MAX_DESCRIPTOR_BYTES - 1),
            Ok((MAX_DESCRIPTOR_BYTES - 1) * 2)
        );
        assert!(descriptor_capacity_after_failure(122, MAX_DESCRIPTOR_BYTES).is_err());
        assert_eq!(
            firmware_size_within_cap(MAX_SMBIOS_BYTES),
            Ok(MAX_SMBIOS_BYTES)
        );
        assert!(firmware_size_within_cap(MAX_SMBIOS_BYTES + 1).is_err());
    }

    #[test]
    fn growth_stops_on_the_first_result_and_follows_each_retry_size() {
        let mut sizes = Vec::new();
        let found = with_growth(8, 4, |size| {
            sizes.push(size);
            if size < 32 {
                Attempt::Retry(size * 2)
            } else {
                Attempt::Done(size)
            }
        });
        assert_eq!(found, Ok(32));
        assert_eq!(sizes, [8, 16, 32]);
    }

    #[test]
    fn growth_returns_a_failure_at_once_and_gives_up_after_its_rounds() {
        let mut calls = 0;
        let failed: Result<u8, _> = with_growth(8, 4, |_| {
            calls += 1;
            Attempt::Fail(Unavailable::PermissionDenied)
        });
        assert_eq!(failed, Err(Unavailable::PermissionDenied));
        assert_eq!(calls, 1);

        let mut calls = 0;
        let exhausted: Result<u8, _> = with_growth(8, 3, |size| {
            calls += 1;
            Attempt::Retry(size + 1)
        });
        assert_eq!(exhausted, Err(Unavailable::Missing));
        assert_eq!(calls, 3);
    }

    #[test]
    fn a_mapped_attempt_keeps_retries_and_failures() {
        assert_eq!(Attempt::Done(2).map(|n| n + 1), Attempt::Done(3));
        assert_eq!(Attempt::<u8>::Retry(9).map(|n| n + 1), Attempt::Retry(9));
        assert_eq!(
            Attempt::<u8>::Fail(Unavailable::Missing).map(|n| n + 1),
            Attempt::Fail(Unavailable::Missing)
        );
    }

    #[test]
    fn returned_bytes_never_exceed_the_buffer_or_the_reported_count() {
        assert_eq!(returned_bytes(&[1, 2, 3, 4], 2).as_slice(), &[1, 2]);
        assert_eq!(returned_bytes(&[1, 2, 3, 4], 0).as_slice(), &[] as &[u8]);
        assert_eq!(
            returned_bytes(&[1, 2, 3, 4], u32::MAX).as_slice(),
            &[1, 2, 3, 4]
        );
    }

    #[test]
    fn the_firmware_calls_name_their_failures_and_follow_a_grown_table() {
        // Size query: zero is the failure the error code names.
        assert_eq!(
            firmware_first_size(0, 5),
            Err(Unavailable::PermissionDenied)
        );
        assert_eq!(firmware_first_size(64, 0), Ok(64));
        assert_eq!(
            firmware_first_size(MAX_SMBIOS_BYTES + 1, 0),
            Err(Unavailable::Missing)
        );

        let buffer = || Zeroizing::new(vec![7u8; 8]);
        assert_eq!(
            firmware_attempt(0, 122, buffer()),
            Attempt::Fail(Unavailable::IoError { os_code: Some(122) })
        );
        assert_eq!(firmware_attempt(12, 0, buffer()), Attempt::Retry(12));
        assert_eq!(
            firmware_attempt(MAX_SMBIOS_BYTES + 1, 0, buffer()),
            Attempt::Fail(Unavailable::Missing)
        );
        assert_eq!(
            firmware_attempt(5, 0, buffer()).map(|table| table.len()),
            Attempt::Done(5)
        );
    }

    #[test]
    fn the_extents_call_is_done_grows_on_more_data_or_fails() {
        let mut bytes = vec![0u8; 16];
        bytes[0..4].copy_from_slice(&12u32.to_le_bytes());
        assert_eq!(
            extents_attempt(true, 0, &bytes, 10, 8).map(|buffer| buffer.len()),
            Attempt::Done(10)
        );
        assert_eq!(
            extents_attempt(false, 234, &bytes, 0, 8),
            Attempt::Retry(12)
        );
        assert_eq!(
            extents_attempt(false, 5, &bytes, 0, 8),
            Attempt::Fail(Unavailable::PermissionDenied)
        );
        // More data but no growth to ask for: the count in the header is not larger.
        assert_eq!(
            extents_attempt(false, 234, &bytes, 0, 12),
            Attempt::Fail(Unavailable::Missing)
        );
    }

    #[test]
    fn the_descriptor_call_is_done_grows_by_its_size_or_doubles_on_failure() {
        let mut bytes = vec![0u8; 8];
        assert_eq!(
            descriptor_attempt(true, 0, &bytes, 8, 1024).map(|buffer| buffer.len()),
            Attempt::Done(8)
        );
        bytes[4..8].copy_from_slice(&4096u32.to_le_bytes());
        assert_eq!(
            descriptor_attempt(true, 0, &bytes, 8, 1024),
            Attempt::Retry(4096)
        );
        assert_eq!(
            descriptor_attempt(false, 122, &bytes, 0, 1024),
            Attempt::Retry(2048)
        );
        assert_eq!(
            descriptor_attempt(false, 5, &bytes, 0, 1024),
            Attempt::Fail(Unavailable::PermissionDenied)
        );
    }

    #[test]
    fn the_adapter_call_reports_a_list_no_adapters_a_retry_or_a_failure() {
        assert_eq!(adapter_attempt(0, 0), Attempt::Done(true));
        assert_eq!(adapter_attempt(232, 0), Attempt::Done(false));
        assert_eq!(adapter_attempt(111, 20_000), Attempt::Retry(20_000));
        assert_eq!(
            adapter_attempt(111, MAX_ADAPTER_BYTES + 1),
            Attempt::Fail(Unavailable::Missing)
        );
        assert_eq!(
            adapter_attempt(87, 0),
            Attempt::Fail(Unavailable::IoError { os_code: Some(87) })
        );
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
            buffer in prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..200),
                ("[A-Za-z0-9 ._-]{1,30}", 0usize..8).prop_map(|(serial, padding)| {
                    let mut buffer = vec![0u8; 36 + padding];
                    let offset = u32::try_from(36 + padding).unwrap();
                    buffer[24..28].copy_from_slice(&offset.to_le_bytes());
                    buffer.extend(serial.bytes());
                    buffer.push(0);
                    buffer
                }),
            ],
        ) {
            let printable = descriptor_serial(&buffer)
                .map(|serial| serial.bytes().all(|b| (0x20..=0x7e).contains(&b)));
            prop_assert!(printable.unwrap_or(true));
        }

        #[test]
        fn the_parser_and_the_contract_oracle_agree_on_arbitrary_descriptors(
            buffer in prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..120),
                (proptest::collection::vec(any::<u8>(), 0..24), 24usize..60).prop_map(
                    |(text, offset)| {
                        let mut buffer = vec![0u8; 36];
                        buffer[24..28].copy_from_slice(&u32::try_from(offset).unwrap().to_le_bytes());
                        buffer.resize(offset.max(36), 0);
                        buffer.extend(text);
                        buffer
                    }
                ),
            ],
        ) {
            let production = descriptor_serial(&buffer).map(|serial| serial.to_string());
            prop_assert_eq!(production, contract_serial(&buffer));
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
