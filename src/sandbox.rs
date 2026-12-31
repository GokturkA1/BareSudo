use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, SE_FILE_OBJECT,
    SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_IS_WELL_KNOWN_GROUP,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
    DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
};
use windows_sys::Win32::Security::{
    ACL, ACL_REVISION, AddMandatoryAce, CONTAINER_INHERIT_ACE, CreateWellKnownSid,
    DACL_SECURITY_INFORMATION, FreeSid, InitializeAcl, LABEL_SECURITY_INFORMATION,
    OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    SYSTEM_MANDATORY_LABEL_ACE, WinAuthenticatedUserSid, WinCapabilityInternetClientSid,
    WinLowLabelSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ALL_ACCESS, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, READ_CONTROL,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemServices::SYSTEM_MANDATORY_LABEL_NO_WRITE_UP;

use crate::win32::{OwnedHandle, last_error, to_wide_null, wide_ptr_to_string, win32_error};

// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)` = 0x800700B7
const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;

fn is_protected_system_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().trim_end_matches('\\').to_lowercase();
    let bytes = norm.as_bytes();
    if norm.is_empty() || norm == "\\" || (bytes.len() == 2 && bytes[1] == b':') {
        return true;
    }
    let protected_exact = [
        "c:\\windows",
        "c:\\windows\\system32",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
        "c:\\users",
    ];
    if protected_exact.contains(&norm.as_str()) {
        return true;
    }
    if let Some(after) = norm.strip_prefix("\\\\") {
        let parts: Vec<&str> = after.split('\\').filter(|p| !p.is_empty()).collect();
        if parts.len() <= 2 {
            return true;
        }
    }
    false
}

pub fn resolve_absolute_dir(raw: &str) -> Result<PathBuf, String> {
    let p = Path::new(raw);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("Failed to resolve current directory: {e}"))?
            .join(p)
    };
    Ok(abs)
}

fn build_low_integrity_sacl_buf() -> Result<Vec<u8>, String> {
    let mut low_sid = [0u8; 68];
    let mut sid_size = low_sid.len() as u32;
    // SAFETY: `low_sid` has space for `SECURITY_MAX_SID_SIZE` (68 bytes).
    let ok = unsafe {
        CreateWellKnownSid(
            WinLowLabelSid,
            ptr::null_mut(),
            low_sid.as_mut_ptr().cast(),
            &mut sid_size,
        )
    };
    if ok == 0 {
        return Err(last_error("CreateWellKnownSid(WinLowLabelSid)"));
    }

    let ace_offset = std::mem::offset_of!(SYSTEM_MANDATORY_LABEL_ACE, SidStart);
    let acl_size = (std::mem::size_of::<ACL>() + ace_offset + sid_size as usize) as u32;
    let mut acl_buf = vec![0u8; acl_size as usize];
    let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();

    // SAFETY: `acl_buf` has `acl_size` writable bytes starting at `acl_ptr`.
    let ok = unsafe { InitializeAcl(acl_ptr, acl_size, ACL_REVISION) };
    if ok == 0 {
        return Err(last_error("InitializeAcl"));
    }

    // SAFETY: `low_sid` holds a valid SID of length `sid_size`.
    let ok = unsafe {
        AddMandatoryAce(
            acl_ptr,
            ACL_REVISION,
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
            low_sid.as_mut_ptr().cast(),
        )
    };
    if ok == 0 {
        return Err(last_error("AddMandatoryAce"));
    }

    Ok(acl_buf)
}

fn grant_sid_on_directory(
    root: &Path,
    sid_ptr: *mut c_void,
    trustee_type: i32,
    access_mask: u32,
    apply_low_label: bool,
) -> Result<(), String> {
    let mut info = DACL_SECURITY_INFORMATION;
    let mut open_access = 0x0004_0000 | READ_CONTROL | FILE_READ_ATTRIBUTES; // WRITE_DAC
    if apply_low_label {
        info |= LABEL_SECURITY_INFORMATION;
        open_access |= 0x0008_0000; // WRITE_OWNER for label update
    }
    let wide = to_wide_null(&root.to_string_lossy());

    // SAFETY: Opening directory handle to merge DACL entry (and optional Low label).
    let raw_dir: HANDLE = unsafe {
        CreateFileW(
            wide.as_ptr(),
            open_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    let dir = OwnedHandle::from_raw(raw_dir)
        .ok_or_else(|| last_error(&format!("CreateFileW({})", root.display())))?;

    let mut orig_dacl: *mut ACL = ptr::null_mut();
    let mut orig_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `orig_dacl` and `orig_sd` are valid out-parameters.
    let err = unsafe {
        GetSecurityInfo(
            dir.as_raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut orig_dacl,
            ptr::null_mut(),
            &mut orig_sd,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(win32_error("GetSecurityInfo", err));
    }

    let mut new_dacl: *mut ACL = ptr::null_mut();
    if !orig_dacl.is_null() {
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: access_mask,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: windows_sys::Win32::Security::Authorization::TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: trustee_type,
                ptstrName: sid_ptr.cast(),
            },
        };

        // SAFETY: Merging `entry` into `orig_dacl` without changing ownership.
        let err = unsafe { SetEntriesInAclW(1, &entry, orig_dacl, &mut new_dacl) };
        if err != ERROR_SUCCESS {
            // SAFETY: `orig_sd` was allocated by `GetSecurityInfo`.
            unsafe {
                LocalFree(orig_sd);
            }
            return Err(win32_error("SetEntriesInAclW", err));
        }
    }

    let mut sacl_buf = if apply_low_label {
        match build_low_integrity_sacl_buf() {
            Ok(b) => Some(b),
            Err(e) => {
                // SAFETY: Cleaning up `LocalAlloc` buffers on error.
                unsafe {
                    if !new_dacl.is_null() {
                        LocalFree(new_dacl.cast());
                    }
                    LocalFree(orig_sd);
                }
                return Err(e);
            }
        }
    } else {
        None
    };

    let sacl_ptr = sacl_buf
        .as_mut()
        .map_or(ptr::null_mut(), |b| b.as_mut_ptr().cast());

    // SAFETY: Applying merged DACL (and optional Low label) without changing ownership.
    let set_err = unsafe {
        SetSecurityInfo(
            dir.as_raw(),
            SE_FILE_OBJECT,
            info,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            sacl_ptr,
        )
    };

    // SAFETY: Releasing `LocalAlloc` buffers returned by Win32 security APIs.
    unsafe {
        if !new_dacl.is_null() {
            LocalFree(new_dacl.cast());
        }
        LocalFree(orig_sd);
    }

    if set_err != ERROR_SUCCESS {
        return Err(win32_error("SetSecurityInfo", set_err));
    }
    Ok(())
}

fn apply_low_sandbox_permissions(root: &Path) -> Result<(), String> {
    let mut auth_sid = [0u8; 68];
    let mut sid_size = auth_sid.len() as u32;
    // SAFETY: `auth_sid` is 68 bytes (`SECURITY_MAX_SID_SIZE`).
    let ok = unsafe {
        CreateWellKnownSid(
            WinAuthenticatedUserSid,
            ptr::null_mut(),
            auth_sid.as_mut_ptr().cast(),
            &mut sid_size,
        )
    };
    if ok == 0 {
        return Err(last_error("CreateWellKnownSid(WinAuthenticatedUserSid)"));
    }

    grant_sid_on_directory(
        root,
        auth_sid.as_mut_ptr().cast(),
        TRUSTEE_IS_WELL_KNOWN_GROUP,
        FILE_ALL_ACCESS,
        true,
    )
}

/// Ensures `path` and its `AppData\Local\Temp` + `AppData\Roaming` directories
/// exist. When `apply_low_label` is true, also grants `Authenticated Users`
/// inheritable access and labels the root directory `Low` (`NO_WRITE_UP`)
/// matching `TinyBox.cpp`, refusing drive/system roots.
pub fn prepare_profile_dirs(raw_path: &str, apply_low_label: bool) -> Result<String, String> {
    let abs = resolve_absolute_dir(raw_path)?;
    if apply_low_label && is_protected_system_path(&abs) {
        return Err(format!(
            "Refusing to apply Low sandbox label to protected path: {}",
            abs.display()
        ));
    }

    if !abs.exists() {
        fs::create_dir_all(&abs).map_err(|e| {
            format!(
                "Failed to create profile directory '{}': {e}",
                abs.display()
            )
        })?;
    }

    if apply_low_label {
        apply_low_sandbox_permissions(&abs)?;
    }

    for sub in ["AppData\\Local\\Temp", "AppData\\Roaming"] {
        let dir = abs.join(sub);
        if !dir.exists() {
            fs::create_dir_all(&dir)
                .map_err(|e| format!("Failed to create directory '{}': {e}", dir.display()))?;
        }
    }

    let s = abs.to_string_lossy().into_owned();
    Ok(if s.len() > 3 {
        s.trim_end_matches('\\').to_string()
    } else {
        s
    })
}

pub struct AppContainerProfile {
    pub name: String,
    pub sid: *mut c_void,
    pub sid_string: String,
    pub folder_path: String,
    pub _internet_sid: Option<Vec<u8>>,
    pub cleanup_on_drop: bool,
}

impl AppContainerProfile {
    pub fn create_or_open(
        name: &str,
        allow_net: bool,
        cleanup_on_drop: bool,
    ) -> Result<Self, String> {
        let wide_name = to_wide_null(name);
        let wide_desc = to_wide_null("BareSudo AppContainer sandbox");
        let mut sid: *mut c_void = ptr::null_mut();

        // SAFETY: Creating (or locating existing) AppContainer profile.
        let hr = unsafe {
            CreateAppContainerProfile(
                wide_name.as_ptr(),
                wide_name.as_ptr(),
                wide_desc.as_ptr(),
                ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr == HRESULT_ALREADY_EXISTS {
            // SAFETY: Profile already exists; derive its deterministic SID.
            let hr2 =
                unsafe { DeriveAppContainerSidFromAppContainerName(wide_name.as_ptr(), &mut sid) };
            if hr2 < 0 || sid.is_null() {
                return Err(win32_error(
                    "DeriveAppContainerSidFromAppContainerName",
                    hr2 as u32,
                ));
            }
        } else if hr < 0 || sid.is_null() {
            return Err(win32_error("CreateAppContainerProfile", hr as u32));
        }

        let sid_string = sid_to_string(sid).unwrap_or_default();
        let folder_path = get_app_container_folder(&sid_string).unwrap_or_default();

        let internet_sid = if allow_net {
            let mut buf = vec![0u8; 68];
            let mut sz = buf.len() as u32;
            // SAFETY: `buf` is 68 bytes (`SECURITY_MAX_SID_SIZE`).
            let ok = unsafe {
                CreateWellKnownSid(
                    WinCapabilityInternetClientSid,
                    ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut sz,
                )
            };
            if ok == 0 {
                // SAFETY: Releasing `sid` allocated by AppContainer APIs.
                unsafe {
                    FreeSid(sid);
                }
                return Err(last_error(
                    "CreateWellKnownSid(WinCapabilityInternetClientSid)",
                ));
            }
            Some(buf)
        } else {
            None
        };

        Ok(Self {
            name: name.to_string(),
            sid,
            sid_string,
            folder_path,
            _internet_sid: internet_sid,
            cleanup_on_drop,
        })
    }

    pub fn grant_read_dir(&self, raw_path: &str) -> Result<String, String> {
        let abs = resolve_absolute_dir(raw_path)?;
        if is_protected_system_path(&abs) {
            return Err(format!(
                "Refusing to modify ACL on protected path: {}",
                abs.display()
            ));
        }
        if !abs.exists() {
            return Err(format!("ShareDir does not exist: {}", abs.display()));
        }
        grant_sid_on_directory(
            &abs,
            self.sid,
            TRUSTEE_IS_UNKNOWN,
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            false,
        )?;
        Ok(abs.to_string_lossy().into_owned())
    }

    pub fn grant_full_dir(&self, raw_path: &str) -> Result<(), String> {
        let abs = resolve_absolute_dir(raw_path)?;
        if is_protected_system_path(&abs) {
            return Err(format!(
                "Refusing to modify ACL on protected path: {}",
                abs.display()
            ));
        }
        grant_sid_on_directory(&abs, self.sid, TRUSTEE_IS_UNKNOWN, FILE_ALL_ACCESS, false)
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        if !self.sid.is_null() {
            // SAFETY: `sid` was returned by `CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`.
            unsafe {
                FreeSid(self.sid);
            }
        }
        if self.cleanup_on_drop {
            let wide_name = to_wide_null(&self.name);
            // SAFETY: Best-effort cleanup of disposable AppContainer profile on exit.
            unsafe {
                DeleteAppContainerProfile(wide_name.as_ptr());
            }
        }
    }
}

fn sid_to_string(sid: *mut c_void) -> Option<String> {
    let mut ptr_str: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is valid; `ConvertSidToStringSidW` allocates `ptr_str` with `LocalAlloc`.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut ptr_str) };
    if ok == 0 || ptr_str.is_null() {
        return None;
    }
    let s = wide_ptr_to_string(ptr_str);
    // SAFETY: Freeing `LocalAlloc` string returned by `ConvertSidToStringSidW`.
    unsafe {
        LocalFree(ptr_str.cast());
    }
    Some(s)
}

fn get_app_container_folder(sid_string: &str) -> Option<String> {
    if sid_string.is_empty() {
        return None;
    }
    let wide_sid = to_wide_null(sid_string);
    let mut path_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `GetAppContainerFolderPath` allocates `path_ptr` with `CoTaskMemAlloc`.
    let hr = unsafe { GetAppContainerFolderPath(wide_sid.as_ptr(), &mut path_ptr) };
    if hr < 0 || path_ptr.is_null() {
        return None;
    }
    let path = wide_ptr_to_string(path_ptr);
    // SAFETY: Freeing `CoTaskMemAlloc` string returned by `GetAppContainerFolderPath`.
    unsafe {
        CoTaskMemFree(path_ptr.cast());
    }
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_system_and_drive_roots() {
        assert!(is_protected_system_path(Path::new(r"C:\")));
        assert!(is_protected_system_path(Path::new(r"C:\Windows")));
        assert!(is_protected_system_path(Path::new(r"C:\Program Files")));
        assert!(is_protected_system_path(Path::new(r"C:\Users")));
        assert!(is_protected_system_path(Path::new(r"\\server\share")));
        assert!(!is_protected_system_path(Path::new(r"C:\Sandbox\Box1")));
    }
}
