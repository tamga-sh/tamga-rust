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
//! is the safe code in `smbios.rs`, `windows_buffers.rs` and `windows_reader.rs`.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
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

use super::windows_buffers::{
    adapter_step, descriptor_capacity_after_failure, descriptor_capacity_after_success,
    extent_count_in_header, extents_capacity_after_failure, firmware_size_to_retry,
    firmware_size_within_cap, region_fits, registry_string, system_drive_from, win32_reason,
    AdapterInfo, AdapterStep,
};
use super::windows_reader::WindowsSystem;
use super::Unavailable;

/// `'RSMB'`: the raw SMBIOS firmware table provider.
const RSMB: u32 = u32::from_be_bytes(*b"RSMB");

/// The calling thread's last Win32 error, named.
fn last_error() -> Unavailable {
    // SAFETY: `GetLastError` takes no arguments and only reads thread-local
    // state.
    win32_reason(unsafe { GetLastError() })
}

/// `Ok` when `succeeded`, otherwise the last Win32 error. Call it straight
/// after the native call it judges, with nothing in between.
fn require(succeeded: bool) -> Result<(), Unavailable> {
    succeeded.then_some(()).ok_or_else(last_error)
}

/// `Ok` for `ERROR_SUCCESS`, otherwise that status, named (registry calls
/// return their error instead of setting the last error).
fn require_status(status: u32) -> Result<(), Unavailable> {
    (status == ERROR_SUCCESS)
        .then_some(())
        .ok_or_else(|| win32_reason(status))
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
        // The handle is only built (and so only closed) when the open worked.
        require(handle != INVALID_HANDLE_VALUE && !handle.is_null()).map(|()| Self(handle))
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
            require(needed != 0)?;
            let size = firmware_size_within_cap(needed)?;

            let mut buffer = Zeroizing::new(vec![0u8; size]);
            // SAFETY: `buffer` is `size` writable bytes, and `size` fits a u32
            // because it was returned as one (and is below the cap).
            let written =
                unsafe { GetSystemFirmwareTable(RSMB, 0, buffer.as_mut_ptr(), size as u32) }
                    as usize;
            require(written != 0)?;
            if let Some(larger) = firmware_size_to_retry(written, buffer.len()) {
                needed = larger;
                continue;
            }
            // The table may also have shrunk; never hand on more than was
            // written.
            buffer.truncate(written);
            return Ok(buffer);
        }
        // The table kept growing between calls.
        Err(Unavailable::Missing)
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
            capacity = extents_capacity_after_failure(
                code,
                extent_count_in_header(buffer.as_bytes()),
                capacity,
            )?;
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
                match descriptor_capacity_after_success(buffer.as_bytes(), capacity) {
                    Some(larger) => capacity = larger,
                    None => return Ok(buffer.into_returned(returned)),
                }
                continue;
            }
            // SAFETY: only thread-local state is read.
            let code = unsafe { GetLastError() };
            capacity = descriptor_capacity_after_failure(code, capacity)?;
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
            match adapter_step(status, size_io as usize)? {
                AdapterStep::Done => return Ok(collect_adapters(&buffer)),
                AdapterStep::Empty => return Ok(Vec::new()),
                AdapterStep::Retry(required) => size = required as u32,
            }
        }
        // The adapter list kept growing between calls.
        Err(Unavailable::Missing)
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
    require(written != 0)?;
    system_drive_from(&buffer, written)
}

/// Every adapter in the list `GetAdaptersAddresses` filled in, as plain data.
/// Which ones qualify is decided by the safe code in `windows_buffers.rs`.
fn collect_adapters(buffer: &AlignedBuffer) -> Vec<AdapterInfo> {
    const MAX_ADAPTERS: usize = 4096;

    let base = buffer.as_bytes().as_ptr() as usize;
    let end = base + buffer.len();

    let mut found = Vec::new();
    let mut node = buffer.as_bytes().as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    for _ in 0..MAX_ADAPTERS {
        if node.is_null()
            || !region_fits(
                node as usize,
                size_of::<IP_ADAPTER_ADDRESSES_LH>(),
                base,
                end,
                align_of::<IP_ADAPTER_ADDRESSES_LH>(),
            )
        {
            break;
        }
        // SAFETY: the pointer is non-null, aligned, and the whole struct lies
        // inside `buffer` (`region_fits`), which `GetAdaptersAddresses` filled
        // and which is borrowed for this call. The fields read are plain
        // integers and pointers; nothing is mutated.
        let adapter = unsafe { &*node };

        let length = adapter.PhysicalAddressLength as usize;
        let name = c_string_inside(adapter.AdapterName, base, end);
        if let (true, Some(name)) = (length <= adapter.PhysicalAddress.len(), name) {
            found.push(AdapterInfo {
                name,
                if_type: adapter.IfType,
                address: Zeroizing::new(adapter.PhysicalAddress[..length].to_vec()),
            });
        }
        node = adapter.Next;
    }
    found
}

/// The NUL-terminated bytes at `name`, only if they lie wholly inside
/// `base..end`.
fn c_string_inside(name: *mut u8, base: usize, end: usize) -> Option<Vec<u8>> {
    let start = name as usize;
    if name.is_null() || !region_fits(start, 1, base, end, 1) {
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
    require_status(status)?;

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

    require_status(status)?;
    // The OS reports how many bytes it wrote; `registry_string` bounds the read
    // by it and refuses a value with an embedded NUL or invalid text.
    require_registry_text(value_type)?;
    registry_string(&data, size as usize)
}

/// Only a `REG_SZ` value is text.
fn require_registry_text(value_type: u32) -> Result<(), Unavailable> {
    (value_type == REG_SZ)
        .then_some(())
        .ok_or(Unavailable::Missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_a_device_that_does_not_exist_is_an_error_not_a_handle() {
        let opened = Handle::open_for_query(r"\\.\TamgaNoSuchDevice0");
        assert!(opened.is_err());
    }

    #[test]
    fn the_registry_text_check_accepts_only_reg_sz() {
        assert_eq!(require_registry_text(REG_SZ), Ok(()));
        assert_eq!(require_registry_text(4), Err(Unavailable::Missing));
        assert_eq!(require_status(0), Ok(()));
        assert_eq!(require_status(5), Err(Unavailable::PermissionDenied));
    }

    #[test]
    fn a_name_pointer_outside_the_buffer_is_refused() {
        let buffer = AlignedBuffer::new(32);
        let base = buffer.as_bytes().as_ptr() as usize;
        let end = base + buffer.len();
        assert!(c_string_inside(ptr::null_mut(), base, end).is_none());
        // One byte past the end, and an address below the start.
        assert!(c_string_inside(end as *mut u8, base, end).is_none());
        assert!(c_string_inside((base - 1) as *mut u8, base, end).is_none());
    }

    #[test]
    fn a_name_inside_the_buffer_needs_its_terminator() {
        let mut buffer = AlignedBuffer::new(16);
        buffer.0[0] = u64::from_le_bytes(*b"{ab}\0\0\0\0");
        let base = buffer.as_bytes().as_ptr() as usize;
        let end = base + buffer.len();
        let name = c_string_inside(base as *mut u8, base, end).unwrap();
        assert_eq!(name, b"{ab}");

        // No NUL before the end of the buffer.
        for word in &mut buffer.0 {
            *word = u64::from_le_bytes([b'x'; 8]);
        }
        assert!(c_string_inside(base as *mut u8, base, end).is_none());
    }

    #[test]
    fn the_wiped_buffer_reports_only_what_the_os_returned() {
        let mut buffer = AlignedBuffer::new(16);
        buffer.0[0] = u64::from_le_bytes([1, 2, 3, 4, 5, 6, 7, 8]);
        let returned = buffer.into_returned(3);
        assert_eq!(returned.as_slice(), &[1, 2, 3]);
        let oversized = AlignedBuffer::new(8).into_returned(u32::MAX);
        assert_eq!(oversized.len(), 8);
    }

    #[test]
    fn the_real_machine_has_a_system_drive_and_a_machine_guid() {
        assert!(system_drive().is_ok());
        assert!(read_machine_guid().is_ok());
    }

    /// Hosted Windows VMs differ: some disks report a serial and some do not
    /// (`SerialNumberOffset` is 0), so "the boot disk reads" is not something a
    /// runner can promise. This checks the reader against the descriptor it was
    /// built from, on whatever disk this machine has: no serial in the
    /// descriptor means `missing`, a serial means the detected fingerprint is
    /// exactly the hash of those bytes. Only numbers are printed, never a
    /// serial.
    #[test]
    fn the_boot_disk_result_agrees_with_the_descriptor_it_came_from() {
        use crate::fingerprint::hardware::{
            hash, normalise, placeholder, windows_buffers::lowest_disk_number,
            windows_reader::WindowsReader, Detector, Reader, Source,
        };

        let system = Win32;
        let extents = system
            .volume_extents()
            .expect("extents of the system volume");
        let disk = lowest_disk_number(&extents).expect("a disk under the system volume");
        let descriptor = system.disk_descriptor(disk).expect("the disk's descriptor");

        let number_at = |at: usize| {
            descriptor
                .get(at..at + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        let (size, serial_offset, bus_type) = (number_at(4), number_at(24), number_at(28));
        println!(
            "boot disk {disk}: returned={} bytes, Size={size:?}, SerialNumberOffset={serial_offset:?}, BusType={bus_type:?}",
            descriptor.len()
        );

        // The serial the descriptor holds, extracted here without the reader's
        // code path: the NUL-terminated bytes at SerialNumberOffset.
        let in_descriptor = serial_offset
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|offset| *offset >= 36 && *offset < descriptor.len())
            .and_then(|offset| {
                let tail = &descriptor[offset..];
                let end = tail.iter().position(|byte| *byte == 0)?;
                Some(tail[..end].to_vec())
            });
        let expected =
            in_descriptor.map(|bytes| normalise::serial(&bytes).and_then(placeholder::gate));

        let reader = WindowsReader(Win32);
        let read = reader.read(Source::BootDiskSerial);
        match (&expected, &read) {
            (None, Err(reason)) => {
                println!("boot-disk-serial: missing (descriptor has no serial): {reason}");
                assert_eq!(*reason, Unavailable::Missing);
            }
            (Some(Err(want)), Err(got)) => {
                println!("boot-disk-serial: {got} (descriptor serial unusable)");
                assert!(want == got, "reasons differ");
            }
            (Some(Ok(want)), Ok(got)) => {
                // Equal, without printing either side.
                assert!(
                    want.as_str() == got.as_str(),
                    "serial differs from the descriptor's"
                );
                let detected = Detector::new("0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40")
                    .unwrap()
                    .sources([Source::BootDiskSerial])
                    .detect_with(&reader)
                    .expect("a serial that reads also detects");
                let recomputed = hash(
                    "0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40",
                    Source::BootDiskSerial,
                    want,
                )
                .unwrap();
                assert!(
                    detected.value() == recomputed,
                    "fingerprint is not the hash of the serial"
                );
                println!("boot-disk-serial: read, fingerprint recomputed from the descriptor");
            }
            _ => panic!("the reader and the descriptor disagree about whether a serial exists"),
        }
    }
}
