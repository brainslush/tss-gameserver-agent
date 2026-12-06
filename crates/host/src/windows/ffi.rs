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
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
    ERROR_SUCCESS, FILETIME, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree, NO_ERROR, SYSTEMTIME,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedUdpTable, UDP_TABLE_OWNER_PID};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, GetTokenInformation, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    TokenElevation, TokenUser, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadDirectoryChangesW,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::IO::{CancelIoEx, OVERLAPPED};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW,
    NotifyServiceStatusChangeW, OpenSCManagerW, QueryServiceConfig2W, QueryServiceObjectSecurity,
    QueryServiceStatusEx, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
    SERVICE_DELAYED_AUTO_START_INFO, SERVICE_NOTIFY_2W, SERVICE_NOTIFY_STATUS_CHANGE,
    SERVICE_STATE_ALL, SERVICE_STATUS_PROCESS, SERVICE_WIN32, SetServiceObjectSecurity,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, INFINITE, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueueUserAPC, SleepEx,
    WaitForSingleObject,
};
use windows_sys::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, FileTimeToSystemTime, GetDynamicTimeZoneInformation,
    SystemTimeToFileTime, SystemTimeToTzSpecificLocalTimeEx, TIME_ZONE_ID_INVALID,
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
    let descriptor = descriptor(sddl)?;
    let path = wide(path.as_os_str());
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: descriptor.0,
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
    named_sddl(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
}

/// The DACL of `path` in SDDL form (`D:…`, flags included). A missing path is `NotFound`.
pub(crate) fn path_dacl(path: &Path) -> io::Result<String> {
    named_sddl(path, DACL_SECURITY_INFORMATION)
}

fn named_sddl(path: &Path, parts: OBJECT_SECURITY_INFORMATION) -> io::Result<String> {
    let path = wide(path.as_os_str());
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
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
        return Err(win32_error(rc));
    }
    let _descriptor = LocalGuard(descriptor);
    descriptor_sddl(descriptor, parts)
}

/// `descriptor`'s `parts` as SDDL.
fn descriptor_sddl(
    descriptor: PSECURITY_DESCRIPTOR,
    parts: OBJECT_SECURITY_INFORMATION,
) -> io::Result<String> {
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

/// A self-relative security descriptor from SDDL, freed on drop.
fn descriptor(sddl: &str) -> io::Result<LocalGuard> {
    let sddl = wide(std::ffi::OsStr::new(sddl));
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
    Ok(LocalGuard(descriptor))
}

/// Sets the explicit ACEs of `dacl` on `path`, protected or not as its `P` flag says; Windows
/// drops the inherited ACEs given and recomputes them from the parent.
pub(crate) fn set_path_dacl(path: &Path, dacl: &str) -> io::Result<()> {
    let descriptor = descriptor(dacl)?;
    let mut present = 0;
    let mut defaulted = 0;
    let mut acl: *mut ACL = ptr::null_mut();
    // SAFETY: the descriptor is valid; `acl` points into it and is used while it lives.
    let ok = unsafe {
        GetSecurityDescriptorDacl(
            descriptor.0,
            &raw mut present,
            &raw mut acl,
            &raw mut defaulted,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if present == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no DACL"));
    }
    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    // SAFETY: the descriptor is valid; both out-pointers are writable.
    let ok =
        unsafe { GetSecurityDescriptorControl(descriptor.0, &raw mut control, &raw mut revision) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let protection = if control & SE_DACL_PROTECTED == 0 {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    } else {
        PROTECTED_DACL_SECURITY_INFORMATION
    };
    let path = wide(path.as_os_str());
    // SAFETY: `path` is NUL-terminated; `acl` lives inside `descriptor`, alive for the call.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | protection,
            ptr::null_mut(),
            ptr::null_mut(),
            acl,
            ptr::null(),
        )
    };
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(win32_error(rc))
    }
}

/// The service's DACL as SDDL. The handle needs `READ_CONTROL`.
pub(crate) fn service_dacl(service: &windows_service::service::Service) -> io::Result<String> {
    let mut needed: u32 = 0;
    // SAFETY: a zero-sized query only reports the size needed.
    let ok = unsafe {
        QueryServiceObjectSecurity(
            service.raw_handle(),
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            0,
            &raw mut needed,
        )
    };
    if ok == 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(i32::try_from(ERROR_INSUFFICIENT_BUFFER).unwrap_or(0)) {
            return Err(e);
        }
    }
    if needed == 0 {
        return Err(io::Error::other(
            "the service manager reported an empty security descriptor",
        ));
    }
    // A `u64` buffer keeps the descriptor aligned.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buf` holds at least `needed` bytes; the handle is valid for the call.
    let ok = unsafe {
        QueryServiceObjectSecurity(
            service.raw_handle(),
            DACL_SECURITY_INFORMATION,
            buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    descriptor_sddl(buf.as_mut_ptr().cast(), DACL_SECURITY_INFORMATION)
}

/// Replaces the service's DACL. The handle needs `WRITE_DAC`.
pub(crate) fn set_service_dacl(
    service: &windows_service::service::Service,
    dacl: &str,
) -> io::Result<()> {
    let descriptor = descriptor(dacl)?;
    // SAFETY: the handle and the descriptor are valid for the call.
    let ok = unsafe {
        SetServiceObjectSecurity(
            service.raw_handle(),
            DACL_SECURITY_INFORMATION,
            descriptor.0,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Creates a directory with `sddl` as its descriptor, or inheriting from its parent.
pub(crate) fn create_dir(path: &Path, sddl: Option<&str>) -> io::Result<()> {
    let descriptor = sddl.map(descriptor).transpose()?;
    let attributes = descriptor.as_ref().map(|d| SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: d.0,
        bInheritHandle: 0,
    });
    let path = wide(path.as_os_str());
    // SAFETY: `path` is NUL-terminated; `attributes` and the descriptor outlive the call.
    let ok = unsafe {
        CreateDirectoryW(
            path.as_ptr(),
            attributes.as_ref().map_or(ptr::null(), ptr::from_ref),
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// This process's token, opened for `TOKEN_QUERY`.
fn process_token() -> io::Result<OwnedHandle> {
    let mut token = ptr::null_mut();
    // SAFETY: the pseudo handle needs no closing; `token` receives a handle we then own.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` is a valid handle we own and nothing else closes.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// The user SID of this process's token, as SDDL names an owner: an alias where one
/// exists (`LA` for the built-in Administrator), `S-1-…` otherwise. So it compares with the
/// owner in [`security_sddl`].
pub(crate) fn token_user() -> io::Result<String> {
    let token = process_token()?;
    let mut needed: u32 = 0;
    // SAFETY: a size query: no buffer, `needed` receives the size.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &raw mut needed,
        )
    };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    // `u64`s, so the buffer is aligned for `TOKEN_USER`.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
    // SAFETY: `buffer` is writable for at least `needed` bytes; the token is valid.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the API wrote a `TOKEN_USER` at the start of the aligned buffer; its SID
    // points into the buffer, which lives until the end of this function.
    let sid: PSID = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is valid; `text` receives a `LocalAlloc`ed NUL-terminated string.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _text = LocalGuard(text.cast());
    // SAFETY: the API wrote a NUL-terminated string at `text`.
    let sid = unsafe { from_wide_ptr(text) };
    // Through a descriptor, so the SID is spelled as SDDL spells an owner.
    let descriptor = descriptor(&format!("O:{sid}"))?;
    let sddl = descriptor_sddl(descriptor.0, OWNER_SECURITY_INFORMATION)?;
    Ok(sddl.strip_prefix("O:").unwrap_or(&sddl).to_owned())
}

/// Makes `owner` (an SDDL SID or alias, such as `BA`) the owner of `path`.
pub(crate) fn set_path_owner(path: &Path, owner: &str) -> io::Result<()> {
    let descriptor = descriptor(&format!("O:{owner}"))?;
    let mut sid: PSID = ptr::null_mut();
    let mut defaulted = 0;
    // SAFETY: the descriptor is valid; `sid` points into it and is used while it lives.
    let ok = unsafe { GetSecurityDescriptorOwner(descriptor.0, &raw mut sid, &raw mut defaulted) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if sid.is_null() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no owner"));
    }
    let path = wide(path.as_os_str());
    // SAFETY: `path` is NUL-terminated; `sid` lives inside `descriptor`, alive for the call.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            sid,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        )
    };
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(win32_error(rc))
    }
}

/// Whether this process's token is elevated.
pub(crate) fn is_elevated() -> io::Result<bool> {
    let token = process_token()?;
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len: u32 = 0;
    // SAFETY: `elevation` is writable for the size passed; the token is valid.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(u32::MAX),
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(elevation.TokenIsElevated != 0)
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

/// Whether the service's automatic start is delayed (`windows-service` can set this but not
/// read it). The handle needs `QUERY_CONFIG`.
pub(crate) fn delayed_auto_start(service: &windows_service::service::Service) -> io::Result<bool> {
    let mut info = SERVICE_DELAYED_AUTO_START_INFO {
        fDelayedAutostart: 0,
    };
    let mut needed: u32 = 0;
    // SAFETY: `Service` owns a valid handle for its lifetime; `info` is writable for the size
    // passed, which is the size of the structure this info level returns.
    let ok = unsafe {
        QueryServiceConfig2W(
            service.raw_handle(),
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            (&raw mut info).cast(),
            u32::try_from(size_of::<SERVICE_DELAYED_AUTO_START_INFO>()).unwrap_or(u32::MAX),
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.fDelayedAutostart != 0)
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

/// A handle to a process, opened with `SYNCHRONIZE` only, to wait for its exit. Holding it
/// keeps the process object, so its PID can't be reused for another process meanwhile.
pub struct ProcessExit(OwnedHandle);

impl ProcessExit {
    /// Opens process `pid`; `None` when there is nothing to wait for: PID 0 (no process) or
    /// a process that is already gone.
    ///
    /// # Errors
    /// When the process exists but can't be opened (access denied, say).
    pub fn open(pid: u32) -> io::Result<Option<Self>> {
        if pid == 0 {
            return Ok(None);
        }
        // SAFETY: no pointers; the returned handle is checked below.
        let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if raw.is_null() {
            let e = io::Error::last_os_error();
            // No process with that PID (any more).
            if e.raw_os_error() == i32::try_from(ERROR_INVALID_PARAMETER).ok() {
                return Ok(None);
            }
            return Err(e);
        }
        // SAFETY: `raw` is a valid process handle we own and nothing else closes.
        Ok(Some(Self(unsafe { OwnedHandle::from_raw_handle(raw) })))
    }

    /// Waits up to `timeout` for the process to exit: `true` once it has, `false` if it is
    /// still running when `timeout` is up.
    ///
    /// # Errors
    /// When the wait itself fails.
    pub fn wait(&self, timeout: std::time::Duration) -> io::Result<bool> {
        // Below `INFINITE`, so a long timeout stays bounded.
        let ms = u32::try_from(timeout.as_millis()).map_or(INFINITE - 1, |ms| ms.min(INFINITE - 1));
        // SAFETY: the handle is valid for `self`'s lifetime.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), ms) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }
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

// ---- Change notifications (service status, directories) and the UTC offset ----

/// 100 ns ticks per second.
const TICKS_PER_SEC: i64 = 10_000_000;

fn filetime_ticks(ft: FILETIME) -> i64 {
    (i64::from(ft.dwHighDateTime) << 32) | i64::from(ft.dwLowDateTime)
}

/// The local time minus UTC at `at`, in seconds, by the host's time-zone rules.
pub(crate) fn local_utc_offset(at: std::time::SystemTime) -> io::Result<i32> {
    let since_1601 = at
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| io::Error::other("time before 1970"))?
        .as_nanos()
        / 100
        + u128::from(116_444_736_000_000_000u64);
    let ticks = u64::try_from(since_1601).map_err(|_| io::Error::other("time out of range"))?;
    let utc_ft = FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    // SAFETY: all-zero is a valid value for these plain structs.
    let mut zone: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `zone` is writable.
    if unsafe { GetDynamicTimeZoneInformation(&raw mut zone) } == TIME_ZONE_ID_INVALID {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let mut local: SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: the pointers are to valid, writable locals.
    let ok = unsafe {
        FileTimeToSystemTime(&raw const utc_ft, &raw mut utc) != 0
            && SystemTimeToTzSpecificLocalTimeEx(&raw const zone, &raw const utc, &raw mut local)
                != 0
    };
    if !ok {
        return Err(io::Error::last_os_error());
    }
    let mut local_ft = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: as above.
    if unsafe { SystemTimeToFileTime(&raw const local, &raw mut local_ft) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let secs = (filetime_ticks(local_ft) - filetime_ticks(utc_ft)) / TICKS_PER_SEC;
    i32::try_from(secs).map_err(|_| io::Error::other("offset out of range"))
}

/// Waits until an APC (a notification callback, an I/O completion or [`wake`]) has run.
pub(crate) fn sleep_alertable() {
    // SAFETY: plain call.
    unsafe { SleepEx(INFINITE, 1) };
}

/// Runs the APCs already queued for this thread, without waiting.
fn drain_apcs() {
    // SAFETY: plain call.
    unsafe { SleepEx(0, 1) };
}

unsafe extern "system" fn no_op_apc(_: usize) {}

/// Interrupts [`sleep_alertable`] on `thread`.
pub(crate) fn wake(thread: std::os::windows::io::RawHandle) -> io::Result<()> {
    // SAFETY: `thread` is a live thread handle the caller owns (a `JoinHandle`'s); the APC
    // does nothing.
    if unsafe { QueueUserAPC(Some(no_op_apc), thread, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The notification buffer of one service; lives at a fixed address until dropped.
struct ServiceSlot {
    notify: SERVICE_NOTIFY_2W,
    fired: std::cell::Cell<bool>,
}

unsafe extern "system" fn service_fired(parameter: *const c_void) {
    // SAFETY: the system passes the `SERVICE_NOTIFY_2W` we registered, the first field of a
    // live `ServiceSlot` (see `ServiceNotify::drop`), whose `pContext` points at its `fired`.
    unsafe {
        let notify = parameter.cast::<SERVICE_NOTIFY_2W>();
        let fired = (*notify).pContext.cast::<std::cell::Cell<bool>>();
        (*fired).set(true);
    }
}

/// Status-change notifications for one service, delivered as APCs to the thread that arms
/// them. Not `Send`: it stays on the watcher thread.
pub(crate) struct ServiceNotify {
    service: Option<windows_service::service::Service>,
    slot: *mut ServiceSlot,
}

impl ServiceNotify {
    pub(crate) fn new(service: windows_service::service::Service) -> Self {
        // SAFETY: all-zero is valid for `SERVICE_NOTIFY_2W` (integers, null pointers, `None`).
        let notify: SERVICE_NOTIFY_2W = unsafe { std::mem::zeroed() };
        let slot = Box::into_raw(Box::new(ServiceSlot {
            notify,
            fired: std::cell::Cell::new(false),
        }));
        Self {
            service: Some(service),
            slot,
        }
    }

    /// The service's current `dwCurrentState`.
    pub(crate) fn current_state(&self) -> io::Result<u32> {
        match &self.service {
            Some(s) => query_service_status(s).map(|(state, _)| state),
            None => Err(io::Error::other("closed")),
        }
    }

    /// Asks for the next change to any state in `mask` (`SERVICE_NOTIFY_*` bits). Must be
    /// called on the thread that then waits in [`sleep_alertable`].
    pub(crate) fn arm(&mut self, mask: u32) -> io::Result<()> {
        let Some(service) = &self.service else {
            return Err(io::Error::other("closed"));
        };
        // SAFETY: `slot` is a live allocation owned by `self`; no callback for it is pending
        // (it is armed only after the previous one fired, or for the first time).
        let code = unsafe {
            let slot = &mut *self.slot;
            slot.fired.set(false);
            slot.notify = std::mem::zeroed();
            slot.notify.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
            slot.notify.pfnNotifyCallback = Some(service_fired);
            slot.notify.pContext = (&raw const slot.fired).cast_mut().cast();
            NotifyServiceStatusChangeW(service.raw_handle(), mask, &raw const slot.notify)
        };
        if code == NO_ERROR {
            Ok(())
        } else {
            Err(win32_error(code))
        }
    }

    /// Whether the notification fired since [`Self::arm`]; then its error code (0 = success).
    pub(crate) fn take_fired(&self) -> Option<u32> {
        // SAFETY: `slot` is live; callbacks run only inside `SleepEx` on this thread, not now.
        let slot = unsafe { &*self.slot };
        slot.fired
            .replace(false)
            .then_some(slot.notify.dwNotificationStatus)
    }
}

impl Drop for ServiceNotify {
    fn drop(&mut self) {
        // Closing the handle cancels the pending registration; then run any callback already
        // queued, so none can touch the slot after it is freed.
        drop(self.service.take());
        drain_apcs();
        // SAFETY: `slot` came from `Box::into_raw` and is freed once; nothing refers to it now.
        drop(unsafe { Box::from_raw(self.slot) });
    }
}

/// 64 KiB, DWORD-aligned, as `ReadDirectoryChangesW` wants.
const DIR_BUFFER_WORDS: usize = 16 * 1024;

#[repr(C)]
struct DirSlot {
    /// First, so the completion routine can find the slot from its `OVERLAPPED` pointer.
    overlapped: OVERLAPPED,
    pending: std::cell::Cell<bool>,
    done: std::cell::Cell<Option<(u32, u32)>>,
    buffer: Box<[u32]>,
}

unsafe extern "system" fn dir_completed(error: u32, bytes: u32, overlapped: *mut OVERLAPPED) {
    // SAFETY: `overlapped` is the first field of a live `#[repr(C)] DirSlot` (see
    // `DirNotify::drop`, which waits for this routine before freeing it).
    unsafe {
        let slot = overlapped.cast::<DirSlot>();
        (*slot).done.set(Some((error, bytes)));
        (*slot).pending.set(false);
    }
}

/// File-name changes in one directory, as completion routines on the arming thread.
pub(crate) struct DirNotify {
    handle: OwnedHandle,
    slot: *mut DirSlot,
}

impl DirNotify {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let wide_path = wide(path.as_os_str());
        // SAFETY: `wide_path` is NUL-terminated; the other arguments are plain values.
        let raw = unsafe {
            CreateFileW(
                wide_path.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh, valid handle we own.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        // SAFETY: all-zero is valid for `OVERLAPPED`.
        let overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        let slot = Box::into_raw(Box::new(DirSlot {
            overlapped,
            pending: std::cell::Cell::new(false),
            done: std::cell::Cell::new(None),
            buffer: vec![0; DIR_BUFFER_WORDS].into_boxed_slice(),
        }));
        Ok(Self { handle, slot })
    }

    /// Starts the next read of changes. Must be called on the thread that then waits in
    /// [`sleep_alertable`]; does nothing while a read is pending.
    pub(crate) fn arm(&mut self) -> io::Result<()> {
        // SAFETY: `slot` is live and no read is pending (checked), so the system holds no
        // pointer into it; the buffer and `OVERLAPPED` stay put until the completion runs.
        let ok = unsafe {
            let slot = &mut *self.slot;
            if slot.pending.get() {
                return Ok(());
            }
            slot.overlapped = std::mem::zeroed();
            slot.done.set(None);
            let ok = ReadDirectoryChangesW(
                self.handle.as_raw_handle(),
                slot.buffer.as_mut_ptr().cast(),
                u32::try_from(DIR_BUFFER_WORDS * 4).unwrap_or(u32::MAX),
                0,
                FILE_NOTIFY_CHANGE_FILE_NAME,
                ptr::null_mut(),
                &raw mut slot.overlapped,
                Some(dir_completed),
            );
            if ok != 0 {
                slot.pending.set(true);
            }
            ok
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The result of a finished read: the records' bytes (none on overflow), or the error.
    pub(crate) fn take(&self) -> Option<Result<Vec<u8>, u32>> {
        // SAFETY: `slot` is live; the completion runs only inside `SleepEx` on this thread.
        let slot = unsafe { &*self.slot };
        let (error, bytes) = slot.done.take()?;
        if error != 0 {
            return Some(Err(error));
        }
        let len = usize::try_from(bytes)
            .unwrap_or(0)
            .min(DIR_BUFFER_WORDS * 4);
        Some(Ok(slot
            .buffer
            .iter()
            .flat_map(|w| w.to_ne_bytes())
            .take(len)
            .collect()))
    }
}

impl Drop for DirNotify {
    fn drop(&mut self) {
        // SAFETY: `slot` is live. A pending read is cancelled and its completion routine
        // (which always runs, with `ERROR_OPERATION_ABORTED` if cancelled) is waited for
        // before the slot is freed.
        unsafe {
            let slot = self.slot;
            if (*slot).pending.get() {
                CancelIoEx(self.handle.as_raw_handle(), &raw const (*slot).overlapped);
                while (*slot).pending.get() {
                    SleepEx(INFINITE, 1);
                }
            }
            drop(Box::from_raw(slot));
        }
    }
}
