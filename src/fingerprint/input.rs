//! What [`crate::Client::activate_machine`] accepts as a fingerprint, and the
//! activation metadata that goes with it.

use serde_json::{json, Map, Value};

use crate::error::FingerprintError;

/// The metadata key the SDK owns. A caller whose own metadata already holds it
/// is refused rather than overwritten or silently dropped.
const RESERVED_KEY: &str = "fingerprint";

/// A fingerprint to activate a machine with, plus how it was derived.
///
/// Build one with `From`: a [`&str`](str), [`String`] or
/// [`&String`](String) is a *custom* fingerprint (typically the output of
/// [`crate::fingerprint::compute`]), and a
/// [`HardwareFingerprint`](crate::fingerprint::hardware::HardwareFingerprint)
/// (feature `hardware-fingerprint`) is a detected one. Activation writes a
/// descriptor of it to `metadata.fingerprint`, so the server learns how
/// strong the fingerprint is without ever seeing a raw hardware value:
///
/// ```json
/// { "fingerprint": { "scheme": "tamga-hw-v1", "source": "boot-disk-serial", "strength": "hardware" } }
/// ```
///
/// A custom fingerprint is described as `{ "scheme": "custom" }`.
///
/// `Debug` shows the descriptor only: a custom fingerprint is chosen by the
/// caller and may be built from raw machine identifiers.
///
/// # What no longer converts
///
/// [`Client::activate_machine`](crate::Client::activate_machine) used to take a
/// `&str`, so anything that deref-coerced to one was accepted. A generic
/// `impl Into<FingerprintInput>` parameter coerces nothing; the impls below cover
/// every borrowed text type (`&str`, `&String`, `&&str`, `&Cow<str>`,
/// `&Box<str>`, `&Arc<str>`, `&Rc<str>`, `&mut String`). What cannot be covered,
/// because it would overlap those impls, is an **owned `String` inside a smart
/// pointer or guard**: `&Arc<String>` (a shared config, say), `&Rc<String>`,
/// `&Box<String>`, `&Cow<String>` and `&MutexGuard<String>`. These compiled
/// against the old signature and need `.as_str()` now (`shared.as_str()`):
///
/// ```compile_fail,E0277
/// use std::sync::Arc;
/// use tamga::fingerprint::FingerprintInput;
/// let shared: Arc<String> = Arc::new("fp".to_owned());
/// let _ = FingerprintInput::from(&shared);
/// ```
///
/// ```compile_fail,E0277
/// use std::rc::Rc;
/// use tamga::fingerprint::FingerprintInput;
/// let shared: Rc<String> = Rc::new("fp".to_owned());
/// let _ = FingerprintInput::from(&shared);
/// ```
///
/// ```compile_fail,E0277
/// use tamga::fingerprint::FingerprintInput;
/// let boxed: Box<String> = Box::new("fp".to_owned());
/// let _ = FingerprintInput::from(&boxed);
/// ```
///
/// ```compile_fail,E0277
/// use std::borrow::Cow;
/// use tamga::fingerprint::FingerprintInput;
/// let owned = "fp".to_owned();
/// let cow: Cow<'_, String> = Cow::Borrowed(&owned);
/// let _ = FingerprintInput::from(&cow);
/// ```
///
/// ```compile_fail,E0277
/// use std::sync::Mutex;
/// use tamga::fingerprint::FingerprintInput;
/// let locked = Mutex::new("fp".to_owned());
/// let guard = locked.lock().unwrap();
/// let _ = FingerprintInput::from(&guard);
/// ```
///
/// The workaround for each is the same, and it compiles:
///
/// ```
/// use std::sync::Arc;
/// use tamga::fingerprint::FingerprintInput;
/// let shared: Arc<String> = Arc::new("fp".to_owned());
/// assert_eq!(FingerprintInput::from(shared.as_str()).value(), "fp");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct FingerprintInput {
    value: String,
    descriptor: Value,
}

impl FingerprintInput {
    /// A caller-chosen fingerprint, sent as is.
    fn custom(value: String) -> Self {
        Self {
            value,
            descriptor: json!({ "scheme": "custom" }),
        }
    }

    /// A fingerprint the SDK derived itself (hardware detection or an
    /// installation identity), with its descriptor.
    pub(crate) fn described(value: String, descriptor: Value) -> Self {
        Self { value, descriptor }
    }

    /// The fingerprint string the server stores.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The descriptor written to `metadata.fingerprint`.
    #[must_use]
    pub fn descriptor(&self) -> &Value {
        &self.descriptor
    }

    /// `metadata` with this fingerprint's descriptor under the reserved
    /// `fingerprint` key. Every other key passes through unchanged; `None`
    /// and JSON `null` both mean "no caller metadata".
    ///
    /// # Errors
    ///
    /// [`FingerprintError::ReservedMetadataKey`] if `metadata` already has a
    /// `fingerprint` key, and [`FingerprintError::MetadataNotAnObject`] if it
    /// is some other JSON value than an object (a key cannot be added to one).
    pub fn merge_metadata(&self, metadata: Option<Value>) -> Result<Value, FingerprintError> {
        let mut object = match metadata {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(object)) => object,
            Some(_) => return Err(FingerprintError::MetadataNotAnObject),
        };
        if object.contains_key(RESERVED_KEY) {
            return Err(FingerprintError::ReservedMetadataKey);
        }
        object.insert(RESERVED_KEY.to_owned(), self.descriptor.clone());
        Ok(Value::Object(object))
    }
}

impl std::fmt::Debug for FingerprintInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FingerprintInput")
            .field("descriptor", &self.descriptor)
            .finish_non_exhaustive()
    }
}

/// Any borrowed text: `&str`, `&String`, `&&str`, `&Cow<str>`, `&Box<str>`,
/// `&Arc<str>` and so on. Before `activate_machine` took
/// `impl Into<FingerprintInput>` these all reached its `&str` parameter by deref
/// coercion, which a generic parameter does not get, so each shape that used to
/// compile is covered by this one impl.
impl<T: AsRef<str> + ?Sized> From<&T> for FingerprintInput {
    fn from(value: &T) -> Self {
        Self::custom(value.as_ref().to_owned())
    }
}

/// A mutable borrow, which also coerced to `&str` before.
impl<T: AsRef<str> + ?Sized> From<&mut T> for FingerprintInput {
    fn from(value: &mut T) -> Self {
        Self::custom((*value).as_ref().to_owned())
    }
}

impl From<String> for FingerprintInput {
    fn from(value: String) -> Self {
        Self::custom(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_is_described_as_custom() {
        let input = FingerprintInput::from("abc");
        assert_eq!(input.value(), "abc");
        assert_eq!(input.descriptor(), &json!({ "scheme": "custom" }));
    }

    #[test]
    fn the_three_string_forms_agree() {
        let owned = String::from("abc");
        let a = FingerprintInput::from("abc");
        let b = FingerprintInput::from(owned.clone());
        let c = FingerprintInput::from(&owned);
        assert!(a == b && b == c);
    }

    #[test]
    fn merging_keeps_every_other_key() {
        let merged = FingerprintInput::from("abc")
            .merge_metadata(Some(json!({ "team": "core", "n": 3 })))
            .unwrap();
        assert_eq!(
            merged,
            json!({ "team": "core", "n": 3, "fingerprint": { "scheme": "custom" } })
        );
    }

    #[test]
    fn no_metadata_and_null_metadata_both_start_empty() {
        let input = FingerprintInput::from("abc");
        let expected = json!({ "fingerprint": { "scheme": "custom" } });
        assert_eq!(input.merge_metadata(None).unwrap(), expected);
        assert_eq!(input.merge_metadata(Some(Value::Null)).unwrap(), expected);
    }

    #[test]
    fn a_caller_fingerprint_key_is_refused_even_when_it_is_null() {
        let input = FingerprintInput::from("abc");
        for existing in [
            json!({ "fingerprint": "mine" }),
            json!({ "fingerprint": null }),
        ] {
            assert_eq!(
                input.merge_metadata(Some(existing)),
                Err(FingerprintError::ReservedMetadataKey)
            );
        }
    }

    #[test]
    fn non_object_metadata_is_refused() {
        let input = FingerprintInput::from("abc");
        for bad in [
            json!([1]),
            json!([]),
            json!("x"),
            json!(""),
            json!(7),
            json!(0),
            json!(true),
            json!(false),
        ] {
            assert_eq!(
                input.merge_metadata(Some(bad)),
                Err(FingerprintError::MetadataNotAnObject)
            );
        }
    }

    /// The caller's own object is consumed by value and a new one is returned:
    /// a clone kept by the caller is untouched, and the merged object is not the
    /// descriptor's storage (changing one cannot change the other).
    #[test]
    fn merging_never_changes_the_callers_metadata_or_the_stored_descriptor() {
        let caller = json!({ "team": "core" });
        let input = FingerprintInput::from("abc");
        let merged = input.merge_metadata(Some(caller.clone())).unwrap();
        assert_eq!(caller, json!({ "team": "core" }));

        let mut merged = merged;
        merged["fingerprint"]["scheme"] = json!("forged");
        assert_eq!(input.descriptor(), &json!({ "scheme": "custom" }));
        // The provenance is bound to the value it was built with.
        assert_eq!(input.value(), "abc");
    }

    #[test]
    fn debug_shows_the_descriptor_and_not_the_value() {
        let shown = format!("{:?}", FingerprintInput::from("super-secret-machine-id"));
        assert!(shown.contains("custom"));
        assert!(!shown.contains("super-secret-machine-id"));
    }
}
