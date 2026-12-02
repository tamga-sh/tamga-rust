//! Turning raw bytes read from a machine into the text that gets hashed.
//!
//! Every rule here is ASCII-only and byte-based. Nothing uses `str::trim`,
//! `to_lowercase`, `char::is_whitespace` or any other Unicode-aware helper,
//! because those would give two fingerprints for one machine depending on the
//! locale or on which SDK ran (a Turkish locale lowercases `I` to a dotless
//! `ı`). Input is `&[u8]`, never `&str`: firmware and kernel files can carry
//! bytes that are not valid UTF-8, and those are judged as bytes.
//!
//! A value that does not normalise is [`Unavailable::Missing`]. The placeholder
//! check is a separate step: see `placeholder`.

use zeroize::Zeroizing;

use super::Unavailable;

/// Space, tab, CR, LF, vertical tab and form feed.
const fn is_ascii_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
}

/// `bytes` without ASCII whitespace at either end, and nothing else removed.
pub(super) fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !is_ascii_whitespace(*byte))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !is_ascii_whitespace(*byte))
        .map_or(start, |last| last + 1);
    &bytes[start..end]
}

/// Printable ASCII, `0x20` to `0x7E`.
const fn is_printable(byte: u8) -> bool {
    byte >= 0x20 && byte <= 0x7e
}

/// The trimmed text of `bytes`, if it is non-empty printable ASCII.
fn printable(bytes: &[u8]) -> Result<Zeroizing<String>, Unavailable> {
    let trimmed = trim_ascii(bytes);
    if trimmed.is_empty() || !trimmed.iter().copied().all(is_printable) {
        return Err(Unavailable::Missing);
    }
    // Printable ASCII is valid UTF-8, so this cannot fail; the fallback only
    // keeps the function total.
    String::from_utf8(trimmed.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| Unavailable::Missing)
}

/// A serial number: trimmed, case preserved, printable ASCII only.
pub(super) fn serial(bytes: &[u8]) -> Result<Zeroizing<String>, Unavailable> {
    printable(bytes)
}

#[cfg(any(target_os = "linux", windows, test))]
/// A machine id or `MachineGuid`: as [`serial`], then folded to lowercase
/// (ASCII `A`-`Z` only). Its format is not validated.
pub(super) fn machine_id(bytes: &[u8]) -> Result<Zeroizing<String>, Unavailable> {
    let mut text = printable(bytes)?;
    text.make_ascii_lowercase();
    Ok(text)
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(any(windows, test))]
const HEX: &[u8; 16] = b"0123456789abcdef";

#[cfg(any(windows, test))]
fn push_hex(out: &mut String, byte: u8) {
    out.push(HEX[usize::from(byte >> 4)] as char);
    out.push(HEX[usize::from(byte & 0x0f)] as char);
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
/// A UUID read as text (sysfs, IOKit): trimmed, exactly `8-4-4-4-12` ASCII
/// hex digits of either case, re-emitted lowercase.
pub(super) fn uuid_text(bytes: &[u8]) -> Result<Zeroizing<String>, Unavailable> {
    let trimmed = trim_ascii(bytes);
    let well_formed = trimmed.len() == 36
        && trimmed.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => hex_value(*byte).is_some(),
        });
    if !well_formed {
        return Err(Unavailable::Missing);
    }
    let mut text = Zeroizing::new(String::with_capacity(36));
    text.extend(
        trimmed
            .iter()
            .map(|byte| char::from(byte.to_ascii_lowercase())),
    );
    Ok(text)
}

#[cfg(any(windows, test))]
/// A UUID from the 16 raw bytes of an SMBIOS type-1 structure.
///
/// From SMBIOS 2.6 on (compared as a `(major, minor)` tuple, so 3.0 counts) the
/// first three fields are little-endian, so bytes 0-3, 4-5 and 6-7 are
/// reversed; before that the bytes are in RFC 4122 order. This is the Linux
/// kernel's `dmi_scan.c` rule, which lets Windows and Linux agree on a
/// dual-boot machine.
pub(super) fn uuid_from_smbios(
    bytes: &[u8],
    version: (u8, u8),
) -> Result<Zeroizing<String>, Unavailable> {
    let raw: &[u8; 16] = bytes.try_into().map_err(|_| Unavailable::Missing)?;
    let mut ordered = Zeroizing::new(*raw);
    if version >= (2, 6) {
        ordered[0..4].reverse();
        ordered[4..6].reverse();
        ordered[6..8].reverse();
    }
    let mut text = Zeroizing::new(String::with_capacity(36));
    for (index, byte) in ordered.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        push_hex(&mut text, *byte);
    }
    Ok(text)
}

#[cfg(any(target_os = "linux", test))]
/// A MAC read as text (sysfs `address`): trimmed, six groups of two ASCII hex
/// digits separated by `:`, re-emitted lowercase.
pub(super) fn mac_text(bytes: &[u8]) -> Result<Zeroizing<String>, Unavailable> {
    let trimmed = trim_ascii(bytes);
    let well_formed = trimmed.len() == 17
        && trimmed.iter().enumerate().all(|(index, byte)| {
            if index % 3 == 2 {
                *byte == b':'
            } else {
                hex_value(*byte).is_some()
            }
        });
    if !well_formed {
        return Err(Unavailable::Missing);
    }
    let mut text = Zeroizing::new(String::with_capacity(17));
    text.extend(
        trimmed
            .iter()
            .map(|byte| char::from(byte.to_ascii_lowercase())),
    );
    Ok(text)
}

#[cfg(any(windows, test))]
/// A MAC from its six raw bytes (Windows `PhysicalAddress`).
pub(super) fn mac_bytes(bytes: &[u8]) -> Result<Zeroizing<String>, Unavailable> {
    if bytes.len() != 6 {
        return Err(Unavailable::Missing);
    }
    let mut text = Zeroizing::new(String::with_capacity(17));
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            text.push(':');
        }
        push_hex(&mut text, *byte);
    }
    Ok(text)
}

#[cfg(any(target_os = "linux", windows, test))]
/// `00:00:00:00:00:00` or `ff:ff:ff:ff:ff:ff`, which no interface owns.
pub(super) fn is_unowned_mac(mac: &str) -> bool {
    mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff"
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn text_normalisers_never_panic_and_only_emit_their_alphabet(
            bytes in prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..64),
                "[ -~]{0,40}".prop_map(String::into_bytes),
                "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                    .prop_map(String::into_bytes),
                "[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}".prop_map(String::into_bytes),
            ],
        ) {
            let printable = |text: &str| text.bytes().all(|b| (0x20..=0x7e).contains(&b));
            prop_assert!(serial(&bytes).map(|text| printable(&text)).unwrap_or(true));
            prop_assert!(machine_id(&bytes)
                .map(|id| printable(&id) && !id.bytes().any(|b| b.is_ascii_uppercase()))
                .unwrap_or(true));
            prop_assert!(uuid_text(&bytes)
                .map(|uuid| uuid.len() == 36 && !uuid.bytes().any(|b| b.is_ascii_uppercase()))
                .unwrap_or(true));
            prop_assert!(mac_text(&bytes)
                .map(|mac| mac.len() == 17 && !mac.bytes().any(|b| b.is_ascii_uppercase()))
                .unwrap_or(true));
        }

        #[test]
        fn well_formed_uuid_and_mac_text_round_trips_to_lowercase(
            uuid in "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            mac in "[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}",
        ) {
            let uuid_text = uuid_text(uuid.as_bytes()).unwrap();
            prop_assert_eq!(uuid_text.as_str(), uuid.to_ascii_lowercase());
            let mac_text = mac_text(mac.as_bytes()).unwrap();
            prop_assert_eq!(mac_text.as_str(), mac.to_ascii_lowercase());
        }

        #[test]
        fn byte_normalisers_never_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..20),
            major in any::<u8>(),
            minor in any::<u8>(),
        ) {
            prop_assert_eq!(mac_bytes(&bytes).is_ok(), bytes.len() == 6);
            prop_assert_eq!(uuid_from_smbios(&bytes, (major, minor)).is_ok(), bytes.len() == 16);
        }
    }
}
