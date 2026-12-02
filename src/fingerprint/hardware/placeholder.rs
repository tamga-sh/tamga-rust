//! The list of filler values firmware and drivers report instead of a real
//! identifier. A value on it is unusable, and detection moves to the next
//! source.
//!
//! The check runs on an already normalised, non-empty value (see `normalise`).

use zeroize::Zeroizing;

use super::Unavailable;

/// UUIDs that are fillers (lowercase, as normalised).
pub(super) const PLACEHOLDER_UUIDS: [&str; 4] = [
    "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
    "03000200-0400-0500-0006-000700080009",
    "00020003-0004-0005-0006-000700080009",
];

/// Strings that are fillers, compared ASCII case-insensitively against the
/// whole value: no substring match and no punctuation tolerance, so
/// `Default string.` and `to be filled by o.e.m` are real values.
pub(super) const PLACEHOLDER_STRINGS: [&str; 13] = [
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

/// Whether `value` is a filler.
///
/// "One repeated character" is a check on characters over the whole value,
/// case-sensitive, and a single character counts (`A`). A hyphenated UUID of
/// one repeated digit is therefore not caught by it: only the four listed
/// UUIDs are.
pub(super) fn is_placeholder(value: &str) -> bool {
    let bytes = value.as_bytes();
    let repeated = bytes
        .split_first()
        .is_some_and(|(first, rest)| rest.iter().all(|byte| byte == first));
    repeated
        || PLACEHOLDER_UUIDS.contains(&value)
        || PLACEHOLDER_STRINGS
            .iter()
            .any(|filler| filler.eq_ignore_ascii_case(value))
}

/// `value`, or [`Unavailable::Placeholder`] if it is a filler.
pub(super) fn gate(value: Zeroizing<String>) -> Result<Zeroizing<String>, Unavailable> {
    if is_placeholder(&value) {
        Err(Unavailable::Placeholder)
    } else {
        Ok(value)
    }
}
