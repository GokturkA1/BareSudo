use std::ffi::c_void;
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GetLastError, HANDLE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, AllocateAndInitializeSid, CreateRestrictedToken, DISABLE_MAX_PRIVILEGE,
    DuplicateTokenEx, FreeSid, GetTokenInformation, IsWellKnownSid, LUID_AND_ATTRIBUTES,
    LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SID_IDENTIFIER_AUTHORITY, SecurityIdentification,
    SecurityImpersonation, SetTokenInformation, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL,
    TOKEN_PRIVILEGES, TokenImpersonation, TokenIntegrityLevel, TokenPrimary, TokenPrivileges,
    TokenSessionId, WinLocalSystemSid,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW, WTSEnumerateProcessesW,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS_PROCESS, SERVICE_STOPPED, StartServiceW,
};
use windows_sys::Win32::System::SystemServices::{MAXIMUM_ALLOWED, SE_GROUP_INTEGRITY};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_INFORMATION, SetThreadToken,
};

use crate::cli::{IntegrityLevel, TokenSource};
use crate::win32::{
    OwnedHandle, ThreadImpersonationGuard, WtsMemory, get_active_session_id, last_error,
    to_wide_null, wide_ptr_to_string,
};

// `SECURITY_MANDATORY_LABEL_AUTHORITY` = { 0, 0, 0, 0, 0, 16 }
const MANDATORY_LABEL_AUTHORITY: SID_IDENTIFIER_AUTHORITY = SID_IDENTIFIER_AUTHORITY {
    Value: [0, 0, 0, 0, 0, 16],
};

struct OwnedServiceHandle(SC_HANDLE);

impl OwnedServiceHandle {
    fn from_raw(h: SC_HANDLE) -> Option<Self> {
        if h.is_null() { None } else { Some(Self(h)) }
    }

    fn as_raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for OwnedServiceHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Exclusively owns a valid SCM/service handle.
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

struct OwnedSid(*mut c_void);

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Pointer was allocated by `AllocateAndInitializeSid`.
            unsafe {
                FreeSid(self.0);
            }
        }
    }
}

pub fn open_current_process_token(desired_access: u32) -> Result<OwnedHandle, String> {
    let mut raw: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), desired_access, &mut raw) };
    if ok == 0 {
        return Err(last_error("OpenProcessToken(current)"));
    }
    OwnedHandle::from_raw(raw).ok_or_else(|| "OpenProcessToken returned null handle".to_string())
}

fn duplicate_token(
    source: &OwnedHandle,
    impersonation_level: i32,
    token_type: i32,
) -> Result<OwnedHandle, String> {
    let mut raw: HANDLE = ptr::null_mut();
    // SAFETY: `source` is a valid token handle; `raw` receives the new token.
    let ok = unsafe {
        DuplicateTokenEx(
            source.as_raw(),
            MAXIMUM_ALLOWED,
            ptr::null(),
            impersonation_level,
            token_type,
            &mut raw,
        )
    };
    if ok == 0 {
        return Err(last_error("DuplicateTokenEx"));
    }
    OwnedHandle::from_raw(raw).ok_or_else(|| "DuplicateTokenEx returned null handle".to_string())
}

fn create_restricted_token(source: &OwnedHandle) -> Result<OwnedHandle, String> {
    let mut raw: HANDLE = ptr::null_mut();
    // SAFETY: Creating a restricted copy stripping privileges (`DISABLE_MAX_PRIVILEGE`).
    let ok = unsafe {
        CreateRestrictedToken(
            source.as_raw(),
            DISABLE_MAX_PRIVILEGE,
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null(),
            &mut raw,
        )
    };
    if ok == 0 {
        return Err(last_error("CreateRestrictedToken"));
    }
    OwnedHandle::from_raw(raw)
        .ok_or_else(|| "CreateRestrictedToken returned null handle".to_string())
}

fn set_token_integrity(token: &OwnedHandle, level: IntegrityLevel) -> Result<(), String> {
    let mut raw_sid: *mut c_void = ptr::null_mut();
    // SAFETY: Creating a 1-subauthority mandatory label SID with the requested RID.
    let ok = unsafe {
        AllocateAndInitializeSid(
            &MANDATORY_LABEL_AUTHORITY,
            1,
            level.rid(),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut raw_sid,
        )
    };
    if ok == 0 || raw_sid.is_null() {
        return Err(last_error("AllocateAndInitializeSid"));
    }
    let sid = OwnedSid(raw_sid);

    let tml = TOKEN_MANDATORY_LABEL {
        Label: windows_sys::Win32::Security::SID_AND_ATTRIBUTES {
            Sid: sid.0,
            Attributes: SE_GROUP_INTEGRITY as u32,
        },
    };
    // SAFETY: `tml` holds a valid mandatory label SID alive for the call duration.
    let ok = unsafe {
        SetTokenInformation(
            token.as_raw(),
            TokenIntegrityLevel,
            (&tml as *const TOKEN_MANDATORY_LABEL).cast(),
            std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error(&format!(
            "SetTokenInformation(TokenIntegrityLevel={})",
            level.as_str()
        )));
    }
    Ok(())
}

fn enable_single_privilege(token: &OwnedHandle, priv_name: &str) -> Result<(), String> {
    let wide = to_wide_null(priv_name);
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: `wide` is NUL-terminated UTF-16; `luid` is valid out-param.
    let ok = unsafe { LookupPrivilegeValueW(ptr::null(), wide.as_ptr(), &mut luid) };
    if ok == 0 {
        return Err(last_error(&format!("LookupPrivilegeValueW({priv_name})")));
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `tp` contains exactly 1 `LUID_AND_ATTRIBUTES` entry.
    let ok = unsafe {
        AdjustTokenPrivileges(
            token.as_raw(),
            0,
            &tp,
            std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    // SAFETY: Reading Win32 error code immediately after `AdjustTokenPrivileges`.
    let err = unsafe { GetLastError() };
    if ok == 0 || err != ERROR_SUCCESS {
        return Err(crate::win32::win32_error(
            &format!("AdjustTokenPrivileges({priv_name})"),
            err,
        ));
    }
    Ok(())
}

fn enable_all_privileges(token: &OwnedHandle) -> Result<(), String> {
    let mut needed = 0u32;
    // SAFETY: Probing required buffer size for `TokenPrivileges`.
    unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenPrivileges,
            ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    // SAFETY: Checking expected `ERROR_INSUFFICIENT_BUFFER`.
    let probe_err = unsafe { GetLastError() };
    if probe_err != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
        return Err(crate::win32::win32_error(
            "GetTokenInformation(TokenPrivileges size)",
            probe_err,
        ));
    }

    let align = std::mem::align_of::<TOKEN_PRIVILEGES>();
    let word_count = (needed as usize).div_ceil(align);
    let mut buf = vec![0usize; word_count];
    let byte_len = buf.len() * std::mem::size_of::<usize>();

    // SAFETY: `buf` is properly aligned and at least `needed` bytes long.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenPrivileges,
            buf.as_mut_ptr().cast(),
            byte_len as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(last_error("GetTokenInformation(TokenPrivileges)"));
    }

    // SAFETY: `GetTokenInformation` populated a valid `TOKEN_PRIVILEGES` header and trailing array.
    unsafe {
        let tp = buf.as_mut_ptr().cast::<TOKEN_PRIVILEGES>();
        let count = (*tp).PrivilegeCount as usize;
        let privs = std::slice::from_raw_parts_mut((*tp).Privileges.as_mut_ptr(), count);
        for item in privs {
            item.Attributes = SE_PRIVILEGE_ENABLED;
        }
        let ok = AdjustTokenPrivileges(
            token.as_raw(),
            0,
            tp,
            needed,
            ptr::null_mut(),
            ptr::null_mut(),
        );
        let err = GetLastError();
        if ok == 0 || err != ERROR_SUCCESS {
            return Err(crate::win32::win32_error("AdjustTokenPrivileges(all)", err));
        }
    }
    Ok(())
}

fn set_thread_impersonation(token: &OwnedHandle) -> Result<(), String> {
    // SAFETY: `token` is a valid impersonation token.
    let ok = unsafe { SetThreadToken(ptr::null(), token.as_raw()) };
    if ok == 0 {
        return Err(last_error("SetThreadToken"));
    }
    Ok(())
}

fn open_process_token_by_pid(pid: u32) -> Result<OwnedHandle, String> {
    if pid == 0 {
        return Err("Invalid PID 0".to_string());
    }
    // SAFETY: Opening process with `PROCESS_QUERY_INFORMATION` for token duplication.
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid) };
    let proc_handle = OwnedHandle::from_raw(raw_proc)
        .ok_or_else(|| last_error(&format!("OpenProcess({pid})")))?;

    let mut raw_tok: HANDLE = ptr::null_mut();
    // SAFETY: `proc_handle` is valid; requesting `TOKEN_DUPLICATE`.
    let ok = unsafe { OpenProcessToken(proc_handle.as_raw(), TOKEN_DUPLICATE, &mut raw_tok) };
    if ok == 0 {
        return Err(last_error(&format!("OpenProcessToken({pid})")));
    }
    OwnedHandle::from_raw(raw_tok)
        .ok_or_else(|| "OpenProcessToken returned null handle".to_string())
}

fn create_system_token() -> Result<OwnedHandle, String> {
    let active_session = get_active_session_id();
    let mut info_ptr: *mut WTS_PROCESS_INFOW = ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: `WTSEnumerateProcessesW` initializes `info_ptr` and `count` on success.
    let ok = unsafe {
        WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info_ptr, &mut count)
    };
    if ok == 0 {
        return Err(last_error("WTSEnumerateProcessesW"));
    }
    let processes = WtsMemory::from_raw(info_ptr, count)
        .ok_or_else(|| "WTSEnumerateProcessesW returned null".to_string())?;

    let mut lsass_pid = 0u32;
    let mut winlogon_pid = 0u32;

    for proc_info in processes.as_slice() {
        if proc_info.pProcessName.is_null() || proc_info.pUserSid.is_null() {
            continue;
        }
        // SAFETY: `pUserSid` is owned by the live `WtsMemory` allocation.
        let is_system = unsafe { IsWellKnownSid(proc_info.pUserSid, WinLocalSystemSid) } != 0;
        if !is_system {
            continue;
        }
        let name = wide_ptr_to_string(proc_info.pProcessName);
        if lsass_pid == 0 && proc_info.SessionId == 0 && name.eq_ignore_ascii_case("lsass.exe") {
            lsass_pid = proc_info.ProcessId;
        } else if winlogon_pid == 0
            && (active_session == 0 || proc_info.SessionId == active_session)
            && name.eq_ignore_ascii_case("winlogon.exe")
        {
            winlogon_pid = proc_info.ProcessId;
        }
    }

    let raw_tok = if lsass_pid != 0 {
        match open_process_token_by_pid(lsass_pid) {
            Ok(tok) => tok,
            Err(_) if winlogon_pid != 0 => open_process_token_by_pid(winlogon_pid)?,
            Err(e) => return Err(e),
        }
    } else if winlogon_pid != 0 {
        open_process_token_by_pid(winlogon_pid)?
    } else {
        return Err("Could not find SYSTEM source process (lsass.exe or winlogon.exe)".to_string());
    };

    duplicate_token(&raw_tok, SecurityIdentification, TokenPrimary)
}

fn start_service_and_get_pid(service_name: &str) -> Result<u32, String> {
    // SAFETY: Connecting to local SCM.
    let raw_scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    let scm = OwnedServiceHandle::from_raw(raw_scm).ok_or_else(|| last_error("OpenSCManagerW"))?;

    let wide_name = to_wide_null(service_name);
    // SAFETY: Opening service with query/start access.
    let raw_svc = unsafe {
        OpenServiceW(
            scm.as_raw(),
            wide_name.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_START,
        )
    };
    let svc = OwnedServiceHandle::from_raw(raw_svc)
        .ok_or_else(|| last_error(&format!("OpenServiceW({service_name})")))?;

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut started = false;

    loop {
        // SAFETY: `SERVICE_STATUS_PROCESS` is a plain Win32 C struct where zero-initialization is valid.
        let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut bytes_needed = 0u32;
        // SAFETY: `status` matches `size_of::<SERVICE_STATUS_PROCESS>()`.
        let ok = unsafe {
            QueryServiceStatusEx(
                svc.as_raw(),
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            )
        };
        if ok == 0 {
            return Err(last_error(&format!("QueryServiceStatusEx({service_name})")));
        }

        if status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId != 0 {
            return Ok(status.dwProcessId);
        }

        if status.dwCurrentState == SERVICE_STOPPED && !started {
            // SAFETY: Starting the service with no arguments.
            let ok = unsafe { StartServiceW(svc.as_raw(), 0, ptr::null()) };
            if ok == 0 {
                return Err(last_error(&format!("StartServiceW({service_name})")));
            }
            started = true;
        } else if status.dwCurrentState != SERVICE_START_PENDING
            && status.dwCurrentState != SERVICE_RUNNING
        {
            return Err(format!(
                "Service '{service_name}' is in unexpected state {}",
                status.dwCurrentState
            ));
        }

        if Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for service '{service_name}' to start"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub struct AcquiredToken {
    pub handle: OwnedHandle,
    _impersonation: Option<ThreadImpersonationGuard>,
}

fn get_token_session_id(token: &OwnedHandle) -> Option<u32> {
    let mut session_id = 0u32;
    let mut ret_len = 0u32;
    // SAFETY: `session_id` matches `size_of::<u32>()` for `TokenSessionId`.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenSessionId,
            (&mut session_id as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        )
    };
    if ok == 0 { None } else { Some(session_id) }
}

pub fn acquire_target_token(
    source: &TokenSource,
    privileged: bool,
    restricted: bool,
    integrity: Option<IntegrityLevel>,
) -> Result<AcquiredToken, String> {
    let current_token = open_current_process_token(MAXIMUM_ALLOWED)?;

    let (target, impersonation) = match source {
        TokenSource::Admin | TokenSource::Current => {
            let tok = if restricted {
                // Create the restricted token directly from the current process token
                // (not a SecurityIdentification duplicate) so non-elevated callers can
                // pass it to `CreateProcessAsUserW` without `SeAssignPrimaryTokenPrivilege`.
                create_restricted_token(&current_token)?
            } else {
                duplicate_token(&current_token, SecurityIdentification, TokenPrimary)?
            };
            (tok, None)
        }
        _ => {
            let guard = ThreadImpersonationGuard;

            let imp_current =
                duplicate_token(&current_token, SecurityImpersonation, TokenImpersonation)?;
            enable_single_privilege(&imp_current, "SeDebugPrivilege")?;
            set_thread_impersonation(&imp_current)?;

            let system_token = create_system_token()?;
            let imp_system =
                duplicate_token(&system_token, SecurityImpersonation, TokenImpersonation)?;
            enable_all_privileges(&imp_system)?;
            set_thread_impersonation(&imp_system)?;

            let raw_target = match source {
                TokenSource::Admin | TokenSource::Current => unreachable!(),
                TokenSource::System => {
                    duplicate_token(&system_token, SecurityIdentification, TokenPrimary)?
                }
                TokenSource::TrustedInstaller => {
                    let pid = start_service_and_get_pid("TrustedInstaller")?;
                    let tok = open_process_token_by_pid(pid)?;
                    duplicate_token(&tok, SecurityIdentification, TokenPrimary)?
                }
                TokenSource::Service(name) => {
                    let pid = start_service_and_get_pid(name)?;
                    let tok = open_process_token_by_pid(pid)?;
                    duplicate_token(&tok, SecurityIdentification, TokenPrimary)?
                }
                TokenSource::Pid(pid) => {
                    let tok = open_process_token_by_pid(*pid)?;
                    duplicate_token(&tok, SecurityIdentification, TokenPrimary)?
                }
            };
            let tok = if restricted {
                create_restricted_token(&raw_target)?
            } else {
                raw_target
            };
            (tok, Some(guard))
        }
    };

    let session_id = get_active_session_id();
    if get_token_session_id(&target) != Some(session_id) {
        // SAFETY: `session_id` points to a valid `u32` (`DWORD`) for `TokenSessionId`.
        let ok = unsafe {
            SetTokenInformation(
                target.as_raw(),
                TokenSessionId,
                (&session_id as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        if ok == 0 {
            return Err(last_error("SetTokenInformation(TokenSessionId)"));
        }
    }

    if let Some(level) = integrity {
        set_token_integrity(&target, level)?;
    }

    if privileged {
        enable_all_privileges(&target)?;
    }

    Ok(AcquiredToken {
        handle: target,
        _impersonation: impersonation,
    })
}
