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
//!
//! Limit of the wiping: the text this file hands on is copied into a
//! `Zeroizing` string and wiped when dropped, but CoreFoundation owns the
//! `CFString` it was copied from, and formatting it goes through a small stack
//! buffer inside the framework. Neither can be wiped from here.

#![allow(unsafe_code)]

use std::ffi::CStr;
use std::fmt::Write as _;

use objc2_core_foundation::{CFDictionary, CFRetained, CFString, CFType};
use objc2_io_kit::{
    io_object_t, IOObjectRelease, IORegistryEntryCreateCFProperty, IOServiceGetMatchingService,
    IOServiceMatching, IO_OBJECT_NULL,
};
use zeroize::Zeroizing;

use super::macos_reader::MacosSystem;
use super::Unavailable;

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

        // SAFETY: the main port is passed as 0, which IOKit documents as the
        // default main port (`kIOMainPortDefault` is a synonym for NULL). The
        // `kIOMainPortDefault` static itself is not used: it only exists from
        // macOS 12, and referencing it would stop a binary from loading on an
        // older system. The matching dictionary is handed over by value:
        // `IOServiceGetMatchingService` consumes one reference to it, which is
        // exactly the one `CFRetained` owns, so it is neither leaked nor
        // released twice. The returned handle is non-zero on success and is
        // owned by the caller.
        let handle = unsafe {
            IOServiceGetMatchingService(
                IO_OBJECT_NULL,
                // SAFETY (cast): a `CFMutableDictionary` is a `CFDictionary`;
                // CoreFoundation's mutable collection types are subtypes of
                // their immutable ones, and the +1 reference moves with it.
                Some(CFRetained::cast_unchecked::<CFDictionary>(matching)),
            )
        };
        // A zero handle means no such service.
        (handle != IO_OBJECT_NULL)
            .then_some(Self(handle))
            .ok_or(Unavailable::IoError { os_code: None })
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
        // `to_string()` would grow its buffer in 32-byte steps and leave an
        // unwiped copy behind; this one is sized up front and wiped on drop.
        let mut text = Zeroizing::new(String::with_capacity(64));
        write!(text, "{string}").map_err(|_| Unavailable::Missing)?;
        Ok(text)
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

/// The real macOS machine.
pub(super) struct IoKit;

impl MacosSystem for IoKit {
    fn platform_property(&self, key: &str) -> Result<Zeroizing<String>, Unavailable> {
        Service::platform_expert()?.string_property(key)
    }
}
