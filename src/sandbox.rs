use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, SE_FILE_OBJECT, SetEntriesInAclW,
    SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP,
};
use windows_sys::Win32::Security::{
    ACL, ACL_REVISION, AddMandatoryAce, CONTAINER_INHERIT_ACE, CreateWellKnownSid,
    DACL_SECURITY_INFORMATION, InitializeAcl, LABEL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
    PSECURITY_DESCRIPTOR, SUB_CONTAINERS_AND_OBJECTS_INHERIT, SYSTEM_MANDATORY_LABEL_ACE,
    WinAuthenticatedUserSid, WinLowLabelSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ALL_ACCESS, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
};
use windows_sys::Win32::System::SystemServices::SYSTEM_MANDATORY_LABEL_NO_WRITE_UP;

use crate::win32::{OwnedHandle, last_error, to_wide_null, win32_error};

fn is_protected_system_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().trim_end_matches('\\').to_lowercase();
    let bytes = norm.as_bytes();
    // Drive root like `c:` or empty or `\`
    if norm.is_empty() || norm == "\\" || (bytes.len() == 2 && bytes[1] == b':') {
        return true;
    }
    // Check common system roots that must never receive a Low mandatory label.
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
    // UNC share root `\\server\share`
    if let Some(after) = norm.strip_prefix("\\\\") {
        let parts: Vec<&str> = after.split('\\').filter(|p| !p.is_empty()).collect();
        if parts.len() <= 2 {
            return true;
        }
    }
    false
}

fn resolve_absolute_dir(raw: &str) -> Result<PathBuf, String> {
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

fn apply_low_sandbox_permissions(root: &Path) -> Result<(), String> {
    let info = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
    let access = 0x0004_0000 | 0x0100_0000 | READ_CONTROL | FILE_READ_ATTRIBUTES; // WRITE_DAC | ACCESS_SYSTEM_SECURITY
    let wide = to_wide_null(&root.to_string_lossy());

    // Try opening with WRITE_DAC | WRITE_OWNER? Standard user can set Low label on own folder
    // with `WRITE_DAC | READ_CONTROL | FILE_READ_ATTRIBUTES` (`ACCESS_SYSTEM_SECURITY` isn't
    // needed for `LABEL_SECURITY_INFORMATION` — `LABEL_SECURITY_INFORMATION` uses `WRITE_OWNER`).
    let _ = access;
    // `WRITE_DAC` (0x40000) | `WRITE_OWNER` (0x80000) | `READ_CONTROL` | `FILE_READ_ATTRIBUTES`
    let label_access = 0x0004_0000 | 0x0008_0000 | READ_CONTROL | FILE_READ_ATTRIBUTES;

    // SAFETY: Opening directory handle to update DACL and Low mandatory label.
    let raw_dir: HANDLE = unsafe {
        CreateFileW(
            wide.as_ptr(),
            label_access,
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
            // SAFETY: `orig_sd` was allocated by `GetSecurityInfo`.
            unsafe {
                LocalFree(orig_sd);
            }
            return Err(last_error("CreateWellKnownSid(WinAuthenticatedUserSid)"));
        }

        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: windows_sys::Win32::Security::Authorization::TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: auth_sid.as_mut_ptr().cast(),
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

    let mut sacl_buf = match build_low_integrity_sacl_buf() {
        Ok(b) => b,
        Err(e) => {
            // SAFETY: Cleaning up `LocalAlloc` buffers from `SetEntriesInAclW` and `GetSecurityInfo`.
            unsafe {
                if !new_dacl.is_null() {
                    LocalFree(new_dacl.cast());
                }
                LocalFree(orig_sd);
            }
            return Err(e);
        }
    };

    // SAFETY: Applying merged DACL (or preserving null DACL) and Low mandatory label.
    let set_err = unsafe {
        SetSecurityInfo(
            dir.as_raw(),
            SE_FILE_OBJECT,
            info,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            sacl_buf.as_mut_ptr().cast(),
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
