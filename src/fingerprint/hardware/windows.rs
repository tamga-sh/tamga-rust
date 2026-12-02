//! Windows reader: Win32 calls through `windows-sys`, no WMI, no processes.
//!
//! This is one of the two files in the crate that contain `unsafe` code (the
//! other is `macos.rs`). Every `unsafe` block carries a `SAFETY` comment
//! naming the invariant it relies on. Everything that comes back from the OS
//! (lengths, offsets, pointers into the returned buffers) is bound-checked
//! before it is used.
//!
//! This file only *acquires* raw bytes and text. Interpreting them (walking
//! SMBIOS structures, reading a descriptor, picking an adapter, normalising)
//! is the safe code in `smbios.rs`, `windows_buffers.rs` and `readers.rs`.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_NO_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, DISK_EXTENT, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    KEY_WOW64_64KEY, REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemFirmwareTable, GetSystemWindowsDirectoryW,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use zeroize::Zeroizing;

use super::windows_buffers::AdapterInfo;
use super::windows_reader::WindowsSystem;
use super::Unavailable;

/// `'RSMB'`: the raw SMBIOS firmware table provider.
const RSMB: u32 = u32::from_be_bytes(*b"RSMB");

/// Upper bounds on what the OS may ask this reader to allocate. Real values are
/// a few KiB; the caps keep a misbehaving driver from steering an allocation.
const MAX_SMBIOS_BYTES: usize = 1 << 20;
const MAX_DESCRIPTOR_BYTES: usize = 1 << 16;
const MAX_ADAPTER_BYTES: usize = 1 << 22;
const MAX_VOLUME_EXTENTS: usize = 1024;

fn unavailable(code: u32) -> Unavailable {
    match code {
        ERROR_ACCESS_DENIED => Unavailable::PermissionDenied,
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Unavailable::Missing,
        other => Unavailable::IoError {
            // The code is a DWORD; `GetLastError` values fit an i32 in practice
            // and a wrap would only change which number is reported.
            os_code: Some(other as i32),
        },
    }
}

fn last_error() -> Unavailable {
    // SAFETY: `GetLastError` takes no arguments and only reads thread-local
    // state.
    unavailable(unsafe { GetLastError() })
}

/// A NUL-terminated UTF-16 copy of `text`.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A zeroed buffer of `bytes` bytes whose start is aligned for any Win32
/// structure. The `Vec<u64>` is the allocation; callers view it as bytes.
struct AlignedBuffer(Vec<u64>);

impl AlignedBuffer {
    fn new(bytes: usize) -> Self {
        Self(vec![0u64; bytes.div_ceil(size_of::<u64>()).max(1)])
    }

    fn len(&self) -> usize {
        self.0.len() * size_of::<u64>()
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr().cast()
    }

    /// The first `returned` bytes (what the OS reported writing), clamped to
    /// the buffer, copied into a wiped-on-drop `Vec`.
    fn into_returned(self, returned: u32) -> Zeroizing<Vec<u8>> {
        let used = usize::try_from(returned).map_or(self.len(), |n| n.min(self.len()));
        Zeroizing::new(self.as_bytes()[..used].to_vec())
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: the pointer and length describe exactly the `Vec<u64>`
        // allocation, every byte of which is initialised, and `u8` has
        // alignment 1.
        unsafe { std::slice::from_raw_parts(self.0.as_ptr().cast(), self.len()) }
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        // The buffers hold device and adapter identifiers.
        for word in &mut self.0 {
            // SAFETY: `word` is a valid, aligned, exclusive reference; the
            // volatile write keeps the compiler from eliding the wipe.
            unsafe { ptr::write_volatile(word, 0) };
        }
    }
}

/// A Win32 handle closed on drop.
struct Handle(HANDLE);

impl Handle {
    /// Opens `path` with access `0`: enough to issue a query IOCTL, and
    /// nothing that needs administrator rights.
    fn open_for_query(path: &str) -> Result<Self, Unavailable> {
        let path = wide(path);
        // SAFETY: `path` is a NUL-terminated UTF-16 string that outlives the
        // call; the security-attributes and template-handle arguments are
        // documented as optional and are null.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(last_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a handle `CreateFileW` returned and this is the
        // only place it is closed. A failed close cannot be acted on from a
        // destructor.
        unsafe { CloseHandle(self.0) };
    }
}

// ── The system seam ───────────────────────────────────────────────────────

/// The real Windows machine.
pub(super) struct Win32;

impl WindowsSystem for Win32 {
    fn firmware_table(&self) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
        // SAFETY: a null buffer with size 0 is the documented way to ask for the
        // required size.
        let mut needed = unsafe { GetSystemFirmwareTable(RSMB, 0, ptr::null_mut(), 0) } as usize;
        // The table can change size between the two calls, so ask again if the
        // second call reports a larger one than the buffer it was given.
        for _ in 0..3 {
            if needed == 0 {
                return Err(last_error());
            }
            if needed > MAX_SMBIOS_BYTES {
                return Err(Unavailable::Missing);
            }

            let mut buffer = Zeroizing::new(vec![0u8; needed]);
            // SAFETY: `buffer` is `needed` writable bytes, and `needed` fits a
            // u32 because it was returned as one (or is below the cap).
            let written =
                unsafe { GetSystemFirmwareTable(RSMB, 0, buffer.as_mut_ptr(), needed as u32) }
                    as usize;
            if written == 0 {
                return Err(last_error());
            }
            if written > buffer.len() {
                // Not filled: `written` is the size now required.
                needed = written;
                continue;
            }
            // The table may also have shrunk; never hand on more than was
            // written.
            buffer.truncate(written);
            return Ok(buffer);
        }
        Err(Unavailable::IoError {
            os_code: Some(ERROR_INSUFFICIENT_BUFFER as i32),
        })
    }

    fn volume_extents(&self) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
        let volume = Handle::open_for_query(&format!(r"\\.\{}", system_drive()?))?;

        let mut capacity = 8usize;
        loop {
            let bytes =
                size_of::<VOLUME_DISK_EXTENTS>() + (capacity - 1) * size_of::<DISK_EXTENT>();
            let mut buffer = AlignedBuffer::new(bytes);
            let mut returned = 0u32;
            // SAFETY: `volume.0` is an open handle. The input buffer is absent
            // (null, 0) as this IOCTL takes none. The output buffer is `bytes`
            // writable bytes, aligned for `VOLUME_DISK_EXTENTS`, and `returned`
            // is a valid out-pointer. No OVERLAPPED is passed, so the call is
            // synchronous.
            let ok = unsafe {
                DeviceIoControl(
                    volume.0,
                    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                    ptr::null(),
                    0,
                    buffer.as_mut_ptr().cast::<c_void>(),
                    bytes as u32,
                    &mut returned,
                    ptr::null_mut(),
                )
            };
            if ok != 0 {
                return Ok(buffer.into_returned(returned));
            }
            // SAFETY: only thread-local state is read.
            let code = unsafe { GetLastError() };
            if code != ERROR_MORE_DATA {
                return Err(unavailable(code));
            }
            // The extent count is filled in even on this error: grow to fit it.
            let wanted = buffer.as_bytes().get(..4).map_or(0, |count| {
                u32::from_le_bytes([count[0], count[1], count[2], count[3]])
            }) as usize;
            if wanted <= capacity || wanted > MAX_VOLUME_EXTENTS {
                return Err(Unavailable::Missing);
            }
            capacity = wanted;
        }
    }

    fn disk_descriptor(&self, disk: u32) -> Result<Zeroizing<Vec<u8>>, Unavailable> {
        let disk = Handle::open_for_query(&format!(r"\\.\PhysicalDrive{disk}"))?;
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };

        let mut capacity = 1024usize;
        loop {
            let mut buffer = AlignedBuffer::new(capacity);
            let mut returned = 0u32;
            // SAFETY: `disk.0` is an open handle. The input is one
            // `STORAGE_PROPERTY_QUERY` that lives across the call and the size
            // passed is its size. The output is `buffer.len()` writable bytes,
            // aligned for `STORAGE_DEVICE_DESCRIPTOR`, and `returned` is a valid
            // out-pointer. No OVERLAPPED is passed, so the call is synchronous.
            let ok = unsafe {
                DeviceIoControl(
                    disk.0,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    ptr::from_ref(&query).cast::<c_void>(),
                    size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                    buffer.as_mut_ptr().cast::<c_void>(),
                    buffer.len() as u32,
                    &mut returned,
                    ptr::null_mut(),
                )
            };
            if ok != 0 {
                // A descriptor larger than the buffer is truncated by the driver:
                // its own `Size` says how much it wanted. Ask again with that,
                // so a serial near the end is not lost.
                let wanted = buffer.as_bytes().get(4..8).map_or(0, |size| {
                    u32::from_le_bytes([size[0], size[1], size[2], size[3]])
                }) as usize;
                if wanted > capacity && wanted <= MAX_DESCRIPTOR_BYTES {
                    capacity = wanted;
                    continue;
                }
                return Ok(buffer.into_returned(returned));
            }
            // SAFETY: only thread-local state is read.
            let code = unsafe { GetLastError() };
            if (code != ERROR_INSUFFICIENT_BUFFER && code != ERROR_MORE_DATA)
                || capacity >= MAX_DESCRIPTOR_BYTES
            {
                return Err(unavailable(code));
            }
            capacity *= 2;
        }
    }

    fn adapters(&self) -> Result<Vec<AdapterInfo>, Unavailable> {
        // Do not skip unicast addresses and do not include all interfaces:
        // anycast, multicast and DNS-server lists are the only things dropped.
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;

        let mut size = 15_000u32;
        for _ in 0..4 {
            let mut buffer = AlignedBuffer::new(size as usize);
            let mut size_io = buffer.len() as u32;
            // SAFETY: the buffer is `size_io` writable bytes, aligned for
            // `IP_ADAPTER_ADDRESSES_LH` (it is a `Vec<u64>`), and `size_io` is a
            // valid in/out pointer. The reserved argument is null.
            let status = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    ptr::null(),
                    buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut size_io,
                )
            };
            match status {
                ERROR_SUCCESS => return Ok(collect_adapters(&buffer)),
                // No adapters at all: nothing to select, not an I/O failure.
                ERROR_NO_DATA => return Ok(Vec::new()),
                ERROR_BUFFER_OVERFLOW => {
                    if size_io as usize > MAX_ADAPTER_BYTES {
                        return Err(Unavailable::Missing);
                    }
                    size = size_io;
                }
                other => return Err(unavailable(other)),
            }
        }
        // The adapter list kept growing between calls.
        Err(Unavailable::IoError {
            os_code: Some(ERROR_BUFFER_OVERFLOW as i32),
        })
    }

    fn machine_guid(&self) -> Result<Zeroizing<String>, Unavailable> {
        read_machine_guid()
    }
}

/// `X:` for the drive Windows is installed on.
fn system_drive() -> Result<String, Unavailable> {
    let mut buffer = [0u16; 260];
    // SAFETY: `buffer` is 260 writable u16 and the length passed is 260.
    let written =
        unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if written == 0 {
        return Err(last_error());
    }
    if written >= buffer.len() {
        return Err(Unavailable::Missing);
    }
    // A drive-lettered path starts `X:`; a UNC or odd root has no boot volume
    // this reader can open.
    match (u8::try_from(buffer[0]), buffer[1]) {
        (Ok(letter), colon) if colon == u16::from(b':') && letter.is_ascii_alphabetic() => {
            Ok(format!("{}:", char::from(letter)))
        }
        _ => Err(Unavailable::Missing),
    }
}

/// Every adapter in the list `GetAdaptersAddresses` filled in, as plain data.
/// Which ones qualify is decided by the safe code in `windows_buffers.rs`.
fn collect_adapters(buffer: &AlignedBuffer) -> Vec<AdapterInfo> {
    const MAX_ADAPTERS: usize = 4096;

    let base = buffer.as_bytes().as_ptr() as usize;
    let end = base + buffer.len();
    let inside = |address: usize, length: usize| {
        address >= base && address.checked_add(length).is_some_and(|last| last <= end)
    };

    let mut found = Vec::new();
    let mut node = buffer.as_bytes().as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    for _ in 0..MAX_ADAPTERS {
        let node_address = node as usize;
        if node.is_null()
            || node_address % align_of::<IP_ADAPTER_ADDRESSES_LH>() != 0
            || !inside(node_address, size_of::<IP_ADAPTER_ADDRESSES_LH>())
        {
            break;
        }
        // SAFETY: the pointer is non-null, aligned, and the whole struct lies
        // inside `buffer`, which `GetAdaptersAddresses` filled and which is
        // borrowed for this call. The fields read are plain integers and
        // pointers; nothing is mutated.
        let adapter = unsafe { &*node };

        let length = adapter.PhysicalAddressLength as usize;
        if length <= adapter.PhysicalAddress.len() {
            if let Some(name) = c_string_inside(adapter.AdapterName, base, end) {
                found.push(AdapterInfo {
                    name,
                    if_type: adapter.IfType,
                    address: Zeroizing::new(adapter.PhysicalAddress[..length].to_vec()),
                });
            }
        }
        node = adapter.Next;
    }
    found
}

/// The NUL-terminated bytes at `name`, only if they lie wholly inside
/// `base..end`.
fn c_string_inside(name: *mut u8, base: usize, end: usize) -> Option<Vec<u8>> {
    let start = name as usize;
    if name.is_null() || start < base || start >= end {
        return None;
    }
    // SAFETY: `start..end` lies inside the adapter buffer (checked above),
    // which is alive and initialised for this call.
    let tail = unsafe { std::slice::from_raw_parts(name.cast_const(), end - start) };
    let length = tail.iter().position(|byte| *byte == 0)?;
    Some(tail[..length].to_vec())
}

/// `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, read through the 64-bit
/// registry view so a 32-bit process sees the same value.
fn read_machine_guid() -> Result<Zeroizing<String>, Unavailable> {
    const MAX_VALUE_BYTES: u32 = 1024;

    let subkey = wide(r"SOFTWARE\Microsoft\Cryptography");
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `subkey` is a NUL-terminated UTF-16 string that outlives the
    // call, and `key` is a valid out-pointer.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(unavailable(status));
    }

    let name = wide("MachineGuid");
    let mut value_type = 0u32;
    let mut data = Zeroizing::new(vec![0u8; MAX_VALUE_BYTES as usize]);
    let mut size = MAX_VALUE_BYTES;
    // SAFETY: `key` is the open key from above, `name` is a NUL-terminated
    // UTF-16 string, `value_type` and `size` are valid out-pointers, and
    // `data` is `size` writable bytes.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            ptr::null(),
            &mut value_type,
            data.as_mut_ptr(),
            &mut size,
        )
    };
    // SAFETY: `key` is open and is closed exactly once, here, on every path
    // after the open.
    unsafe { RegCloseKey(key) };

    if status != ERROR_SUCCESS {
        return Err(unavailable(status));
    }
    if value_type != REG_SZ {
        return Err(Unavailable::Missing);
    }
    let used = (size as usize).min(data.len());
    let units: Zeroizing<Vec<u16>> = Zeroizing::new(
        data[..used]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|unit| *unit != 0)
            .collect(),
    );
    let text = String::from_utf16(&units).map_err(|_| Unavailable::Missing)?;
    Ok(Zeroizing::new(text))
}
