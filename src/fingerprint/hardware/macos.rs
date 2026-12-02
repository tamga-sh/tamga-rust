//! macOS reader: IOKit's `IOPlatformExpertDevice`.
//!
//! This is one of the two files in the crate that contain `unsafe` code (the
//! other is `windows.rs`). The IOKit entry points come from `objc2-io-kit`,
//! which generates them from the Apple SDK headers; the unsafe surface is the
//! three raw calls below, each with its own `SAFETY` comment.
//!
//! Every IOKit handle and CoreFoundation object is released on every path:
//! the service handle by [`Service`]'s `Drop`, the CF objects by
//! `CFRetained`'s.

#![allow(unsafe_code)]

use std::ffi::CStr;

use objc2_core_foundation::{CFDictionary, CFRetained, CFString, CFType};
use objc2_io_kit::{
    io_object_t, kIOMainPortDefault, IOObjectRelease, IORegistryEntryCreateCFProperty,
    IOServiceGetMatchingService, IOServiceMatching, IO_OBJECT_NULL,
};
use zeroize::Zeroizing;

use super::Unavailable;

/// `IOPlatformUUID`.
pub(super) const PLATFORM_UUID_KEY: &str = "IOPlatformUUID";
/// `IOPlatformSerialNumber`.
pub(super) const PLATFORM_SERIAL_KEY: &str = "IOPlatformSerialNumber";

const PLATFORM_EXPERT_CLASS: &CStr = c"IOPlatformExpertDevice";

/// An IOKit service handle that is released when dropped.
struct Service(io_object_t);

impl Service {
    fn platform_expert() -> Result<Self, Unavailable> {
        // SAFETY: `PLATFORM_EXPERT_CLASS` is a NUL-terminated C string that
        // outlives the call. `IOServiceMatching` returns a retained dictionary
        // or null, which the binding maps to `None`.
        let matching = unsafe { IOServiceMatching(PLATFORM_EXPERT_CLASS.as_ptr()) }
            .ok_or(Unavailable::IoError { os_code: None })?;

        // SAFETY: `kIOMainPortDefault` is an extern static the IOKit framework
        // defines; reading it has no preconditions. The matching dictionary is
        // handed over by value: `IOServiceGetMatchingService` consumes one
        // reference to it, which is exactly the one `CFRetained` owns, so it is
        // neither leaked nor released twice. The returned handle is non-zero
        // on success and is owned by the caller.
        let handle = unsafe {
            IOServiceGetMatchingService(
                kIOMainPortDefault,
                // SAFETY (cast): a `CFMutableDictionary` is a `CFDictionary`;
                // CoreFoundation's mutable collection types are subtypes of
                // their immutable ones, and the +1 reference moves with it.
                Some(CFRetained::cast_unchecked::<CFDictionary>(matching)),
            )
        };
        if handle == IO_OBJECT_NULL {
            return Err(Unavailable::IoError { os_code: None });
        }
        Ok(Self(handle))
    }

    /// A string property of the service, or `Missing` when the key is absent
    /// or holds something other than a string.
    fn string_property(&self, key: &str) -> Result<Zeroizing<String>, Unavailable> {
        let key = CFString::from_str(key);
        // SAFETY: `self.0` is a live service handle (`Drop` has not run). `key`
        // is a valid `CFString` for the duration of the call, and a null
        // allocator means the default allocator. The binding wraps the
        // returned +1 reference in `CFRetained`, so it is released on drop.
        let value: Option<CFRetained<CFType>> =
            unsafe { IORegistryEntryCreateCFProperty(self.0, Some(&key), None, 0) };
        let value = value.ok_or(Unavailable::Missing)?;
        let string = value
            .downcast::<CFString>()
            .map_err(|_| Unavailable::Missing)?;
        Ok(Zeroizing::new(string.to_string()))
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        // `IOObjectRelease` has no safe-to-ignore failure mode here: the handle
        // is ours and is released exactly once, and a failed release cannot be
        // acted on from a destructor.
        IOObjectRelease(self.0);
    }
}

/// The raw text of one `IOPlatformExpertDevice` property.
pub(super) fn platform_property(key: &str) -> Result<Zeroizing<String>, Unavailable> {
    Service::platform_expert()?.string_property(key)
}
