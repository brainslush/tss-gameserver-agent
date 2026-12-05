//! The Windows API calls the agent needs that no safe crate covers. The only file in the
//! workspace allowed to use `unsafe`; keep it small.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME,
    GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedUdpTable, UDP_TABLE_OWNER_PID};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    QueryServiceStatusEx, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_STATE_ALL,
    SERVICE_STATUS_PROCESS, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::windows_rules::ProcessEntry;

/// Frees memory the API allocated with `LocalAlloc`.
struct LocalGuard(*mut c_void);

impl Drop for LocalGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from an API documented to allocate with `LocalAlloc`,
            // and is freed once.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Creates a new file (fails if it exists) whose security descriptor is `sddl` from the
/// start, so no other account can open it in between.
pub(crate) fn create_new_with_sddl(path: &Path, sddl: &str) -> io::Result<File> {
    let sddl = wide(std::ffi::OsStr::new(sddl));
    let path = wide(path.as_os_str());
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated; `descriptor` receives a `LocalAlloc`ed pointer.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let _descriptor = LocalGuard(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: `path` is NUL-terminated; `attributes` and the descriptor outlive the call.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_WRITE,
            0,
            &raw const attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid file handle we own and nothing else closes.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

/// The owner and DACL of `path` in SDDL form (`O:…D:…`).
pub(crate) fn security_sddl(path: &Path) -> io::Result<String> {
    let path = wide(path.as_os_str());
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    // SAFETY: `path` is NUL-terminated; only the descriptor out-pointer is requested.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            parts,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(rc).unwrap_or(i32::MAX),
        ));
    }
    let _descriptor = LocalGuard(descriptor);
    let mut text: *mut u16 = ptr::null_mut();
    let mut len: u32 = 0;
    // SAFETY: `descriptor` is valid; `text` receives a `LocalAlloc`ed string of `len` WCHARs.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            parts,
            &raw mut text,
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let _text = LocalGuard(text.cast());
    // SAFETY: the API wrote `len` WCHARs at `text`.
    let units = unsafe { std::slice::from_raw_parts(text, len as usize) };
    Ok(String::from_utf16_lossy(units)
        .trim_end_matches('\0')
        .to_owned())
}

fn win32_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
}

/// Closes a service-manager handle.
struct ScGuard(SC_HANDLE);

impl Drop for ScGuard {
    fn drop(&mut self) {
        // SAFETY: the handle came from `OpenSCManagerW` and is closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// A NUL-terminated UTF-16 string at `p`, lossily decoded.
///
/// # Safety
/// `p` is null or points at a NUL-terminated UTF-16 string.
unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: the caller guarantees a terminating NUL, so every read up to it is in bounds.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` units before the NUL were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

/// One service as `EnumServicesStatusExW` reports it.
pub(crate) struct RawService {
    pub name: String,
    /// `dwCurrentState`.
    pub state: u32,
    /// `dwProcessId`; 0 when the service has no process.
    pub pid: u32,
}

/// A service's raw `dwCurrentState` and `dwProcessId`. `windows-service` reports the process
/// only while running; this keeps it in the pending states too.
pub(crate) fn query_service_status(
    service: &windows_service::service::Service,
) -> io::Result<(u32, u32)> {
    // SAFETY: an all-zero `SERVICE_STATUS_PROCESS` is valid (integers only).
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed: u32 = 0;
    // SAFETY: `Service` owns a valid handle for its lifetime; `status` is writable for the
    // size passed.
    let ok = unsafe {
        QueryServiceStatusEx(
            service.raw_handle(),
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            u32::try_from(size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(u32::MAX),
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((status.dwCurrentState, status.dwProcessId))
}

/// Every Win32 service, with its state and process.
pub(crate) fn enum_services() -> io::Result<Vec<RawService>> {
    // SAFETY: null machine and database names mean the local, active database.
    let manager = unsafe {
        OpenSCManagerW(
            ptr::null(),
            ptr::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    };
    if manager.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _manager = ScGuard(manager);
    // `u64` elements keep the entries (which hold pointers) aligned.
    let mut buf: Vec<u64> = vec![0; 8 * 1024];
    let mut resume: u32 = 0;
    let mut services = Vec::new();
    loop {
        let mut needed: u32 = 0;
        let mut returned: u32 = 0;
        let bytes = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
        // SAFETY: `buf` is writable for `bytes` bytes; the out-pointers are valid locals.
        let ok = unsafe {
            EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr().cast(),
                bytes,
                &raw mut needed,
                &raw mut returned,
                &raw mut resume,
                ptr::null(),
            )
        };
        let more = if ok == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_MORE_DATA.cast_signed()) {
                return Err(e);
            }
            true
        } else {
            false
        };
        // SAFETY: the call wrote `returned` entries at the start of `buf`, and their string
        // pointers point into `buf`, which is not touched until they are read.
        let entries = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                returned as usize,
            )
        };
        for entry in entries {
            let status = entry.ServiceStatusProcess;
            services.push(RawService {
                // SAFETY: the API's service names are NUL-terminated strings in `buf`.
                name: unsafe { from_wide_ptr(entry.lpServiceName) },
                state: status.dwCurrentState,
                pid: status.dwProcessId,
            });
        }
        if !more {
            return Ok(services);
        }
        if returned == 0 {
            buf.resize((needed as usize).div_ceil(8) + 1, 0);
        }
    }
}

/// Every process: its PID, parent PID and executable name.
pub(crate) fn process_snapshot() -> io::Result<Vec<ProcessEntry>> {
    // SAFETY: no pointers; the returned handle is checked below.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a valid handle we own and nothing else closes.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: an all-zero `PROCESSENTRY32W` is valid (integers and a `u16` array).
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX);
    let mut procs = Vec::new();
    // SAFETY: `entry` is a valid, sized `PROCESSENTRY32W`.
    let mut ok = unsafe { Process32FirstW(snapshot.as_raw_handle(), &raw mut entry) };
    while ok != 0 {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        procs.push(ProcessEntry {
            pid: entry.th32ProcessID,
            parent: entry.th32ParentProcessID,
            exe: String::from_utf16_lossy(&entry.szExeFile[..len]),
        });
        // SAFETY: as above.
        ok = unsafe { Process32NextW(snapshot.as_raw_handle(), &raw mut entry) };
    }
    Ok(procs)
}

/// A process's creation time as a `FILETIME` (100 ns ticks since 1601).
pub(crate) fn process_start_ticks(pid: u32) -> io::Result<u64> {
    // SAFETY: no pointers; the returned handle is checked below.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a valid process handle we own and nothing else closes.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: the handle is valid; the four out-pointers are valid locals.
    let ok = unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &raw mut created,
            &raw mut exited,
            &raw mut kernel,
            &raw mut user,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// The raw `dwLocalPort` of every bound UDP endpoint, IPv4 and IPv6.
pub(crate) fn udp_local_ports() -> io::Result<Vec<u32>> {
    // Row sizes in `u32`s and the port's index in a row (`MIB_UDPROW_OWNER_PID`,
    // `MIB_UDP6ROW_OWNER_PID`); the table starts with `dwNumEntries`.
    let mut ports = Vec::new();
    for (family, row, port_at) in [(AF_INET, 3, 1), (AF_INET6, 7, 5)] {
        let mut buf: Vec<u32> = vec![0; 1024];
        loop {
            let mut size = u32::try_from(buf.len() * 4).unwrap_or(u32::MAX);
            // SAFETY: `buf` is writable for `size` bytes; `size` is a valid local.
            let rc = unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr().cast(),
                    &raw mut size,
                    0,
                    u32::from(family),
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if rc == NO_ERROR {
                break;
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                return Err(win32_error(rc));
            }
            buf.resize((size as usize).div_ceil(4) + 1, 0);
        }
        let count = buf[0] as usize;
        ports.extend(
            (0..count)
                .map(|i| 1 + i * row + port_at)
                .map_while(|at| buf.get(at).copied()),
        );
    }
    Ok(ports)
}

/// A `REG_DWORD` under `HKEY_LOCAL_MACHINE`; `None` when the key or value doesn't exist.
pub(crate) fn registry_dword(key: &str, value: &str) -> io::Result<Option<u32>> {
    let key = wide(std::ffi::OsStr::new(key));
    let value = wide(std::ffi::OsStr::new(value));
    let mut data: u32 = 0;
    let mut size = u32::try_from(size_of::<u32>()).unwrap_or(4);
    // SAFETY: `key` and `value` are NUL-terminated; `data` is writable for `size` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&raw mut data).cast(),
            &raw mut size,
        )
    };
    match rc {
        ERROR_SUCCESS => Ok(Some(data)),
        ERROR_FILE_NOT_FOUND => Ok(None),
        rc => Err(win32_error(rc)),
    }
}
