use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStringExt;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::{
    CopySid, GetLengthSid, GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    TokenElevation, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::GetFullPathNameW;
use windows_sys::Win32::System::Diagnostics::Debug::{
    FORMAT_MESSAGE_ALLOCATE_BUFFER, FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
    FormatMessageW,
};
use windows_sys::Win32::System::Environment::{DestroyEnvironmentBlock, GetCommandLineW};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSActive,
    WTSEnumerateSessionsW, WTSFreeMemory,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcessToken, SetThreadToken,
};

pub struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }

    pub fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `OwnedHandle` exclusively owns a valid Win32 handle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub struct OwnedEnvBlock(*mut c_void);

impl OwnedEnvBlock {
    pub fn from_raw(ptr: *mut c_void) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    pub fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for OwnedEnvBlock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Pointer was allocated by `CreateEnvironmentBlock`.
            unsafe {
                DestroyEnvironmentBlock(self.0);
            }
        }
    }
}

pub struct WtsMemory<T> {
    ptr: *mut T,
    count: usize,
}

impl<T> WtsMemory<T> {
    pub fn from_raw(ptr: *mut T, count: u32) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self {
                ptr,
                count: count as usize,
            })
        }
    }

    pub fn as_slice(&self) -> &[T] {
        if self.count == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `ptr` points to `count` valid initialized `T` items from WTS.
            unsafe { std::slice::from_raw_parts(self.ptr, self.count) }
        }
    }
}

impl<T> Drop for WtsMemory<T> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: Pointer was returned by a `WTSEnumerate*` API.
            unsafe {
                WTSFreeMemory(self.ptr.cast());
            }
        }
    }
}

pub struct ThreadImpersonationGuard;

impl Drop for ThreadImpersonationGuard {
    fn drop(&mut self) {
        // SAFETY: Passing null clears the current thread's impersonation token.
        unsafe {
            SetThreadToken(ptr::null(), ptr::null_mut());
        }
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: Win32 guarantees WTS/system wide strings are NUL-terminated.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        OsString::from_wide(slice).to_string_lossy().into_owned()
    }
}

pub fn get_command_line() -> String {
    // SAFETY: `GetCommandLineW` returns a process-lifetime NUL-terminated UTF-16 string.
    let ptr = unsafe { GetCommandLineW() };
    wide_ptr_to_string(ptr)
}

pub fn get_module_path() -> Result<String, String> {
    let mut buf = vec![0u16; 32768];
    // SAFETY: `buf` has valid writable space for `buf.len()` UTF-16 code units.
    let len = unsafe { GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return Err(last_error("GetModuleFileNameW"));
    }
    Ok(OsString::from_wide(&buf[..len as usize])
        .to_string_lossy()
        .into_owned())
}

pub fn get_full_path_name(raw: &str) -> Result<String, String> {
    let wide = to_wide_null(raw);
    let mut buf = vec![0u16; 32768];
    // SAFETY: `wide` is NUL-terminated UTF-16; `buf` holds `buf.len()` writable UTF-16 units.
    let len = unsafe {
        GetFullPathNameW(
            wide.as_ptr(),
            buf.len() as u32,
            buf.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    if len == 0 || (len as usize) >= buf.len() {
        return Err(last_error(&format!("GetFullPathNameW({raw})")));
    }
    Ok(OsString::from_wide(&buf[..len as usize])
        .to_string_lossy()
        .into_owned())
}

pub fn get_current_dir_string() -> String {
    std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub fn last_error(api: &str) -> String {
    // SAFETY: Reading the thread-local Win32 error code is always safe.
    let code = unsafe { GetLastError() };
    win32_error(api, code)
}

pub fn win32_error(api: &str, code: u32) -> String {
    let mut msg_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `FORMAT_MESSAGE_ALLOCATE_BUFFER` asks Windows to allocate `msg_ptr` with `LocalAlloc`.
    let len = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER
                | FORMAT_MESSAGE_FROM_SYSTEM
                | FORMAT_MESSAGE_IGNORE_INSERTS,
            ptr::null(),
            code,
            0x0409, // en-US fallback
            (&mut msg_ptr as *mut *mut u16).cast(),
            0,
            ptr::null(),
        )
    };
    let detail = if len > 0 && !msg_ptr.is_null() {
        // SAFETY: `msg_ptr` holds `len` valid UTF-16 code units allocated by `FormatMessageW`.
        unsafe {
            let s = std::slice::from_raw_parts(msg_ptr, len as usize);
            let out = OsString::from_wide(s).to_string_lossy().trim().to_string();
            LocalFree(msg_ptr.cast());
            out
        }
    } else {
        let mut fallback_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: Same contract as above.
        let fb_len = unsafe {
            FormatMessageW(
                FORMAT_MESSAGE_ALLOCATE_BUFFER
                    | FORMAT_MESSAGE_FROM_SYSTEM
                    | FORMAT_MESSAGE_IGNORE_INSERTS,
                ptr::null(),
                code,
                0,
                (&mut fallback_ptr as *mut *mut u16).cast(),
                0,
                ptr::null(),
            )
        };
        if fb_len > 0 && !fallback_ptr.is_null() {
            // SAFETY: Valid allocation from `FormatMessageW`.
            unsafe {
                let s = std::slice::from_raw_parts(fallback_ptr, fb_len as usize);
                let out = OsString::from_wide(s).to_string_lossy().trim().to_string();
                LocalFree(fallback_ptr.cast());
                out
            }
        } else {
            String::new()
        }
    };

    if detail.is_empty() {
        format!("{api} failed (error {code})")
    } else {
        format!("{api} failed (error {code}): {detail}")
    }
}

pub fn is_current_process_elevated() -> Result<bool, String> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `raw_token` is valid out-param.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
    if ok == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    let token = OwnedHandle::from_raw(raw_token)
        .ok_or_else(|| "OpenProcessToken returned null handle".to_string())?;

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    // SAFETY: `elevation` buffer matches `size_of::<TOKEN_ELEVATION>()`.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    if ok == 0 {
        return Err(last_error("GetTokenInformation(TokenElevation)"));
    }

    Ok(elevation.TokenIsElevated != 0)
}

/// Returns the caller's own session ID via `ProcessIdToSessionId` (avoiding
/// multi-user/RDP ambiguity), falling back to the first `WTSActive` session.
pub fn get_active_session_id() -> u32 {
    let mut session_id = 0u32;
    // SAFETY: `GetCurrentProcessId` is always safe; `session_id` is a valid out-param.
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) };
    if ok != 0 {
        return session_id;
    }

    let mut info_ptr: *mut WTS_SESSION_INFOW = ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: `WTSEnumerateSessionsW` initializes `info_ptr` and `count` on success.
    let ok = unsafe {
        WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info_ptr, &mut count)
    };
    if ok == 0 {
        return 0;
    }
    let Some(sessions) = WtsMemory::from_raw(info_ptr, count) else {
        return 0;
    };
    for session in sessions.as_slice() {
        if session.State == WTSActive {
            return session.SessionId;
        }
    }
    0
}

/// Copies the current process token's user SID into an owned byte buffer.
pub fn get_current_user_sid() -> Result<Vec<u8>, String> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
    if ok == 0 {
        return Err(last_error("OpenProcessToken(TOKEN_QUERY)"));
    }
    let token = OwnedHandle::from_raw(raw_token)
        .ok_or_else(|| "OpenProcessToken returned null handle".to_string())?;

    let mut needed = 0u32;
    // SAFETY: Probing required buffer size for `TokenUser`.
    unsafe {
        GetTokenInformation(token.as_raw(), TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    // SAFETY: Checking expected `ERROR_INSUFFICIENT_BUFFER`.
    let err = unsafe { GetLastError() };
    if err != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
        return Err(win32_error("GetTokenInformation(TokenUser size)", err));
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    // SAFETY: `buf` is pointer-aligned and holds at least `needed` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            (buf.len() * std::mem::size_of::<usize>()) as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(last_error("GetTokenInformation(TokenUser)"));
    }

    // SAFETY: `GetTokenInformation(TokenUser)` initialized a valid `TOKEN_USER` with valid SID.
    unsafe {
        let tu = &*(buf.as_ptr().cast::<TOKEN_USER>());
        let sid_len = GetLengthSid(tu.User.Sid);
        if sid_len == 0 {
            return Err("GetLengthSid returned 0".to_string());
        }
        let mut sid_copy = vec![0u8; sid_len as usize];
        let ok = CopySid(sid_len, sid_copy.as_mut_ptr().cast(), tu.User.Sid);
        if ok == 0 {
            return Err(last_error("CopySid"));
        }
        Ok(sid_copy)
    }
}
