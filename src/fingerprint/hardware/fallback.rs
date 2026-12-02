//! The ordered fallback shared by the readers whose source has several
//! candidate files or fields.

use super::{Reading, Unavailable};

/// Ordered fallback within one source.
///
/// Candidates are tried lazily in order. A candidate that does not exist
/// (`None`) is skipped; the first existing candidate with a usable value wins,
/// so an empty, invalid or placeholder candidate falls through to the next. If
/// none is usable the reason is the **first existing** candidate's, or
/// `missing` when no candidate exists.
pub(super) fn first_usable<'a>(
    candidates: impl IntoIterator<Item = &'a dyn Fn() -> Option<Reading>>,
) -> Reading {
    let mut first_reason = None;
    for candidate in candidates {
        match candidate() {
            None => {}
            Some(Ok(value)) => return Ok(value),
            Some(Err(reason)) => {
                first_reason.get_or_insert(reason);
            }
        }
    }
    Err(first_reason.unwrap_or(Unavailable::Missing))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use zeroize::Zeroizing;

    use super::*;

    fn usable(text: &str) -> Option<Reading> {
        Some(Ok(Zeroizing::new(text.to_owned())))
    }

    #[test]
    fn the_first_usable_candidate_wins_and_later_ones_are_not_evaluated() {
        // The candidates are pulled lazily: a counting iterator shows that only
        // the first one was asked for.
        let pulled = Cell::new(0);
        let first = || usable("first");
        let second = || usable("second");
        let third = || usable("third");
        let candidates: [&dyn Fn() -> Option<Reading>; 3] = [&first, &second, &third];
        let counted = candidates
            .into_iter()
            .inspect(|_| pulled.set(pulled.get() + 1));
        let found = first_usable(counted);
        assert_eq!(found.as_deref().ok().map(String::as_str), Some("first"));
        assert_eq!(pulled.get(), 1);
    }

    #[test]
    fn an_unusable_candidate_falls_through_and_an_absent_one_is_skipped() {
        let placeholder = || Some(Err(Unavailable::Placeholder));
        let absent = || None;
        let good = || usable("good");
        let found = first_usable([&placeholder as &dyn Fn() -> Option<Reading>, &absent, &good]);
        assert_eq!(found.as_deref().ok().map(String::as_str), Some("good"));
    }

    #[test]
    fn when_none_is_usable_the_first_existing_candidates_reason_wins() {
        let absent = || None;
        let denied = || Some(Err(Unavailable::PermissionDenied));
        let missing = || Some(Err(Unavailable::Missing));
        let found = first_usable([&absent as &dyn Fn() -> Option<Reading>, &denied, &missing]);
        assert_eq!(found.unwrap_err(), Unavailable::PermissionDenied);
    }

    #[test]
    fn no_candidate_at_all_is_missing() {
        let absent = || None;
        let found = first_usable([&absent as &dyn Fn() -> Option<Reading>, &absent]);
        assert_eq!(found.unwrap_err(), Unavailable::Missing);
    }
}
