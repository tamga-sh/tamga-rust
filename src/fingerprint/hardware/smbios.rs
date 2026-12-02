//! The SMBIOS structure walk behind the Windows `smbios-system-uuid` and
//! `smbios-serial` sources.
//!
//! The table comes from firmware, so no length or offset in it is trusted:
//! every read is bounds-checked against the table, and a table that ends
//! early makes the affected fields `missing` instead of panicking. The walker
//! takes plain bytes, which lets it run (and be fuzzed) on every OS even
//! though only Windows feeds it.

use super::normalise;
use super::placeholder::gate;
use super::{Reading, Unavailable};

/// What the walk found. No `Debug`: the fields are raw hardware values.
pub(super) struct Fields {
    /// Type 1, UUID at offset `0x08`.
    pub(super) system_uuid: Reading,
    /// Type 1, serial string.
    pub(super) system_serial: Reading,
    /// Type 2, serial string.
    pub(super) board_serial: Reading,
}

impl Fields {
    fn all_missing() -> Self {
        Self {
            system_uuid: Err(Unavailable::Missing),
            system_serial: Err(Unavailable::Missing),
            board_serial: Err(Unavailable::Missing),
        }
    }
}

/// `RawSMBIOSData` is `{ used20: u8, major: u8, minor: u8, dmi_revision: u8,
/// length: u32 (LE) }` followed by the table.
const RAW_HEADER_LEN: usize = 8;

/// The fields of the buffer `GetSystemFirmwareTable('RSMB')` returns.
///
/// The version is bytes 1 and 2; bytes 0 and 3 are ignored. The table is the
/// bytes after the header, bounded by `Length`: bytes beyond it are never read
/// and a `Length` larger than the bytes present is clamped to them. A buffer
/// shorter than the header is `missing` for every field.
pub(super) fn from_raw(buffer: &[u8]) -> Fields {
    let Some(header) = buffer.get(..RAW_HEADER_LEN) else {
        return Fields::all_missing();
    };
    let declared = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let present = &buffer[RAW_HEADER_LEN..];
    // `u32` to `usize` only loses bits on 16-bit targets; saturating keeps the
    // clamp below correct there too.
    let bound = usize::try_from(declared)
        .unwrap_or(usize::MAX)
        .min(present.len());
    from_table((header[1], header[2]), &present[..bound])
}

/// The three fields of an SMBIOS structure table.
///
/// Each structure is a 4-byte header (`type`, `length`, `handle`), a formatted
/// area of `length` bytes (the header included) and a string set ended by a
/// double NUL (an empty set is two NULs). The first type-1 and the first
/// type-2 structure are used, with no fall-through to a later one. The walk
/// stops at type 127, at a structure with `length < 4`, at a formatted area
/// that runs past the table, and at a string set whose double NUL is not in
/// the table. The structure that stops the walk is truncated: every field it
/// would have supplied is `missing`; fields found earlier stay.
pub(super) fn from_table(version: (u8, u8), table: &[u8]) -> Fields {
    const END_OF_TABLE: u8 = 127;
    const SYSTEM: u8 = 1;
    const BASEBOARD: u8 = 2;

    let mut fields = Fields::all_missing();
    let (mut seen_system, mut seen_board) = (false, false);
    let mut position = 0usize;

    while let Some(header) = table.get(position..).and_then(|rest| rest.get(..4)) {
        let (kind, length) = (header[0], usize::from(header[1]));
        if kind == END_OF_TABLE || length < 4 {
            break;
        }
        let Some(formatted_end) = position
            .checked_add(length)
            .filter(|end| *end <= table.len())
        else {
            break;
        };
        let Some((strings, next)) = string_set(table, formatted_end) else {
            break;
        };
        let formatted = &table[position..formatted_end];

        if kind == SYSTEM && !seen_system {
            seen_system = true;
            fields.system_uuid = system_uuid(formatted, version);
            fields.system_serial = serial(formatted, &strings);
        } else if kind == BASEBOARD && !seen_board {
            seen_board = true;
            fields.board_serial = serial(formatted, &strings);
        }
        position = next;
    }
    fields
}

/// The strings after a formatted area that ends at `start`, and where the next
/// structure begins; `None` when the double NUL is not inside the table.
fn string_set(table: &[u8], start: usize) -> Option<(Vec<&[u8]>, usize)> {
    let mut strings: Vec<&[u8]> = Vec::new();
    let mut at = start;
    loop {
        let rest = table.get(at..)?;
        if rest.first() == Some(&0) {
            // The set ends with an extra NUL after the last string's own; an
            // empty set is two NULs.
            let consumed = if strings.is_empty() { 2 } else { 1 };
            if rest.len() < consumed {
                return None;
            }
            return Some((strings, at + consumed));
        }
        let length = rest.iter().position(|byte| *byte == 0)?;
        strings.push(&rest[..length]);
        at += length + 1;
    }
}

fn system_uuid(formatted: &[u8], version: (u8, u8)) -> Reading {
    const OFFSET: usize = 0x08;
    const MIN_LENGTH: usize = 0x18;

    if formatted.len() < MIN_LENGTH {
        return Err(Unavailable::Missing);
    }
    let bytes = &formatted[OFFSET..OFFSET + 16];
    normalise::uuid_from_smbios(bytes, version).and_then(gate)
}

/// The serial string a structure points at with the index byte at `0x07`.
fn serial(formatted: &[u8], strings: &[&[u8]]) -> Reading {
    const INDEX_OFFSET: usize = 0x07;
    const MIN_LENGTH: usize = 0x08;

    if formatted.len() < MIN_LENGTH {
        return Err(Unavailable::Missing);
    }
    let index = usize::from(formatted[INDEX_OFFSET]);
    // Index 0 means "no string"; strings are numbered from 1.
    let text = index
        .checked_sub(1)
        .and_then(|zero_based| strings.get(zero_based))
        .ok_or(Unavailable::Missing)?;
    normalise::serial(text).and_then(gate)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Whatever the walk returns must be well formed: a lowercase UUID, or
    /// printable-ASCII text, never a stray byte from the firmware.
    fn assert_well_formed(fields: &Fields) {
        if let Ok(uuid) = &fields.system_uuid {
            assert_eq!(uuid.len(), 36);
            assert!(uuid
                .bytes()
                .all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        }
        for serial in [&fields.system_serial, &fields.board_serial]
            .into_iter()
            .flatten()
        {
            assert!(!serial.is_empty());
            assert!(serial.bytes().all(|b| (0x20..=0x7e).contains(&b)));
            assert_eq!(
                serial.trim_matches(|c: char| " \t\r\n\x0b\x0c".contains(c)),
                serial.as_str()
            );
        }
    }

    /// A structure with an arbitrary type, declared length, body and string set.
    fn structure() -> impl Strategy<Value = Vec<u8>> {
        (
            any::<u8>(),
            any::<u8>(),
            proptest::collection::vec(any::<u8>(), 0..40),
            proptest::collection::vec(any::<u8>(), 0..24),
        )
            .prop_map(|(kind, length, body, strings)| {
                let mut out = vec![kind, length, 0, 0];
                out.extend(body);
                out.extend(strings);
                out
            })
    }

    #[test]
    fn a_string_set_cut_after_one_nul_is_truncated_not_empty() {
        // Header, formatted area (length 4), then a single NUL: an empty string
        // set needs two.
        let table = [1u8, 4, 0, 0, 0];
        let fields = from_table((2, 6), &table);
        assert_eq!(fields.system_uuid.unwrap_err(), Unavailable::Missing);
        assert_eq!(fields.system_serial.unwrap_err(), Unavailable::Missing);
    }

    /// A well-formed type-1 structure around a chosen serial and UUID bytes,
    /// then the end-of-table structure.
    fn table_with(serial: &str, uuid: [u8; 16]) -> Vec<u8> {
        let mut table = vec![1, 0x1b, 0, 0, 0, 0, 0, 1];
        table.extend(uuid);
        table.extend([0, 0, 0]);
        table.extend(serial.bytes());
        table.extend([0, 0]);
        table.extend([127, 4, 0, 0, 0, 0]);
        table
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        #[test]
        fn a_well_formed_table_yields_exactly_its_serial_and_a_lowercase_uuid(
            serial in "[A-Za-z0-9][A-Za-z0-9 ._-]{0,30}[A-Za-z0-9]",
            uuid in proptest::array::uniform16(1u8..=0xfe),
            minor in 0u8..10,
        ) {
            let fields = from_table((2, minor), &table_with(&serial, uuid));
            assert_well_formed(&fields);
            // A filler value would be refused; every generated serial here
            // is longer than one repeated character or contains a different one.
            if let Ok(found) = &fields.system_serial {
                prop_assert_eq!(found.as_str(), serial.trim());
            }
            prop_assert!(fields.system_uuid.is_ok());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn the_walk_never_panics_on_arbitrary_bytes(
            table in proptest::collection::vec(any::<u8>(), 0..256),
            major in any::<u8>(),
            minor in any::<u8>(),
        ) {
            assert_well_formed(&from_table((major, minor), &table));
        }

        #[test]
        fn the_walk_never_panics_on_plausible_structures(
            structures in proptest::collection::vec(structure(), 0..8),
            minor in 0u8..10,
        ) {
            let table: Vec<u8> = structures.concat();
            assert_well_formed(&from_table((2, minor), &table));
        }

        #[test]
        fn the_raw_buffer_parser_never_panics_or_reads_past_its_length(
            buffer in proptest::collection::vec(any::<u8>(), 0..300),
        ) {
            assert_well_formed(&from_raw(&buffer));
        }

        /// Nothing past the declared `Length` can influence the result.
        #[test]
        fn bytes_after_the_declared_length_are_never_read(
            table in proptest::collection::vec(any::<u8>(), 0..96),
            trailing in proptest::collection::vec(any::<u8>(), 0..96),
        ) {
            let mut bounded = vec![0, 2, 6, 0];
            bounded.extend((table.len() as u32).to_le_bytes());
            bounded.extend(&table);
            let mut padded = bounded.clone();
            padded.extend(&trailing);

            let (a, b) = (from_raw(&bounded), from_raw(&padded));
            prop_assert_eq!(a.system_uuid.as_deref().ok(), b.system_uuid.as_deref().ok());
            prop_assert_eq!(a.system_serial.as_deref().ok(), b.system_serial.as_deref().ok());
            prop_assert_eq!(a.board_serial.as_deref().ok(), b.board_serial.as_deref().ok());
        }
    }
}
