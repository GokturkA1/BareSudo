use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, REVOKE_ACCESS,
    SE_FILE_OBJECT, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_IS_USER,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
    DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
};
use windows_sys::Win32::Security::{
    ACL, ACL_REVISION, AddMandatoryAce, CONTAINER_INHERIT_ACE, CreateWellKnownSid,
    DACL_SECURITY_INFORMATION, FreeSid, InitializeAcl, LABEL_SECURITY_INFORMATION,
    OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    SYSTEM_MANDATORY_LABEL_ACE, WinCapabilityInternetClientSid, WinLowLabelSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ALL_ACCESS, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, READ_CONTROL,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemServices::SYSTEM_MANDATORY_LABEL_NO_WRITE_UP;

use crate::win32::{
    OwnedHandle, get_current_user_sid, get_full_path_name, last_error, to_wide_null,
    wide_ptr_to_string, win32_error,
};

// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)` = 0x800700B7
const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;

/// Strips `\\?\`, `\\.\`, and `\\?\UNC\` prefixes, converts `/` to `\`,
/// removes trailing backslashes, and lowercases (locale-independent).
fn canonical_string_normalize(raw: &str) -> String {
    let mut s = raw.replace('/', "\\");
    if let Some(rest) = s
        .strip_prefix("\\\\?\\UNC\\")
        .or_else(|| s.strip_prefix("\\\\?\\unc\\"))
    {
        s = format!("\\\\{rest}");
    } else if let Some(rest) = s
        .strip_prefix("\\\\?\\")
        .or_else(|| s.strip_prefix("\\\\.\\"))
    {
        s = rest.to_string();
    }
    let trimmed = s.trim_end_matches('\\');
    trimmed.to_lowercase()
}

fn is_same_or_descendant(norm: &str, root_norm: &str) -> bool {
    if root_norm.is_empty() {
        return false;
    }
    if norm == root_norm {
        return true;
    }
    norm.len() > root_norm.len()
        && norm.starts_with(root_norm)
        && norm.as_bytes()[root_norm.len()] == b'\\'
}

fn is_protected_normalized(norm: &str, extra_env_roots: &[String]) -> bool {
    let bytes = norm.as_bytes();
    // Empty, lone `\`, or drive root (`c:`, `d:`, ...).
    if norm.is_empty() || norm == "\\" || (bytes.len() == 2 && bytes[1] == b':') {
        return true;
    }
    // Block all UNC paths (`\\server\share\...`, including normalized `\\?\UNC\...`).
    if norm.starts_with("\\\\") {
        return true;
    }

    // Block entire subtrees of system roots.
    for base in [
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
    ] {
        if is_same_or_descendant(norm, base) {
            return true;
        }
    }

    // Block `C:\Users` and any direct user profile root `C:\Users\<name>`.
    if let Some(rest) = norm.strip_prefix("c:\\users") {
        if rest.is_empty() {
            return true;
        }
        if let Some(after_slash) = rest.strip_prefix('\\')
            && !after_slash.contains('\\')
        {
            return true;
        }
    }

    // Dynamic env roots (handles non-C: system drives and custom profile locations).
    for env_root in extra_env_roots {
        let r = canonical_string_normalize(env_root);
        if r.is_empty() {
            continue;
        }
        if is_same_or_descendant(norm, &r) {
            return true;
        }
    }

    false
}

fn is_protected_profile_dir(norm: &str, user_profile: Option<&str>) -> bool {
    let Some(up) = user_profile else {
        return false;
    };
    let up_norm = canonical_string_normalize(up);
    if up_norm.is_empty() {
        return false;
    }
    if norm == up_norm {
        return true;
    }
    // Block `%USERPROFILE%\AppData` as a subtree; only strict subdirectories
    // under `%USERPROFILE%\AppData\Local\Temp` remain allowed.
    let appdata_norm = format!("{up_norm}\\appdata");
    let temp_norm = format!("{up_norm}\\appdata\\local\\temp");
    if is_same_or_descendant(norm, &appdata_norm) {
        let is_temp_subdir = norm.len() > temp_norm.len()
            && norm.starts_with(&temp_norm)
            && norm.as_bytes()[temp_norm.len()] == b'\\';
        return !is_temp_subdir;
    }
    let sensitive_children = [
        "desktop",
        "documents",
        "downloads",
        "pictures",
        "videos",
        "music",
    ];
    if sensitive_children
        .iter()
        .any(|sub| norm == format!("{up_norm}\\{sub}"))
    {
        return true;
    }
    let sensitive_subtrees = [".ssh", ".gnupg", ".aws"];
    sensitive_subtrees
        .iter()
        .any(|sub| is_same_or_descendant(norm, &format!("{up_norm}\\{sub}")))
}

fn is_protected_onedrive_dir(norm: &str, onedrive_roots: &[String]) -> bool {
    for root in onedrive_roots {
        let root_norm = canonical_string_normalize(root);
        if root_norm.is_empty() {
            continue;
        }
        if norm == root_norm {
            return true;
        }
        if ["desktop", "documents", "pictures"]
            .iter()
            .any(|sub| norm == format!("{root_norm}\\{sub}"))
        {
            return true;
        }
    }
    false
}

fn collect_onedrive_roots() -> Vec<String> {
    let mut roots = Vec::new();
    for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Ok(val) = std::env::var(var)
            && !val.is_empty()
        {
            roots.push(val);
        }
    }
    roots
}

fn collect_system_subtree_roots() -> Vec<String> {
    let mut roots = Vec::new();
    for var in [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
    ] {
        if let Ok(val) = std::env::var(var)
            && !val.is_empty()
        {
            roots.push(val);
        }
    }
    roots
}

/// Canonicalizes `path` if it exists; otherwise canonicalizes its nearest
/// existing ancestor and re-appends the missing trailing components.
/// This catches symlinks/junctions even for not-yet-created subdirectories.
fn canonicalize_with_ancestors(path: &Path) -> Option<PathBuf> {
    let mut missing = Vec::new();
    for ancestor in path.ancestors() {
        if let Ok(mut canon) = fs::canonicalize(ancestor) {
            for part in missing.into_iter().rev() {
                canon.push(part);
            }
            return Some(canon);
        }
        if let Some(name) = ancestor.file_name() {
            missing.push(name.to_os_string());
        } else {
            break;
        }
    }
    None
}

fn is_protected_system_path(path: &Path) -> bool {
    // 1) Resolve `.` / `..` / `/` / relative paths via Win32 `GetFullPathNameW`.
    let raw = path.to_string_lossy();
    let full = get_full_path_name(&raw).unwrap_or_else(|_| raw.into_owned());
    let norm_full = canonical_string_normalize(&full);

    let env_roots = collect_system_subtree_roots();
    let user_profile = std::env::var("USERPROFILE").ok();
    let onedrive_roots = collect_onedrive_roots();
    let public_dir = std::env::var("PUBLIC").ok();

    let check_one = |n: &str| -> bool {
        if is_protected_normalized(n, &env_roots) {
            return true;
        }
        if is_protected_profile_dir(n, user_profile.as_deref()) {
            return true;
        }
        if is_protected_onedrive_dir(n, &onedrive_roots) {
            return true;
        }
        if let Some(ref pub_dir) = public_dir
            && n == canonical_string_normalize(pub_dir)
        {
            return true;
        }
        false
    };

    if check_one(&norm_full) {
        return true;
    }

    // 2) Canonicalize the target path or its nearest existing ancestor so
    // symlinks/junctions are caught even when the leaf directory does not exist yet.
    if let Some(canon) = canonicalize_with_ancestors(Path::new(&full)) {
        let norm_canon = canonical_string_normalize(&canon.to_string_lossy());
        if check_one(&norm_canon) {
            return true;
        }
    }

    false
}

pub fn resolve_absolute_dir(raw: &str) -> Result<PathBuf, String> {
    let full = get_full_path_name(raw)?;
    Ok(PathBuf::from(full))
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

fn revoke_sid_on_directory(root: &Path, sid_ptr: *mut c_void) {
    let wide = to_wide_null(&root.to_string_lossy());
    // SAFETY: Opening directory handle to revoke only our AppContainer SID's ACE.
    let raw_dir: HANDLE = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0x0004_0000 | READ_CONTROL | FILE_READ_ATTRIBUTES, // WRITE_DAC
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    let Some(dir) = OwnedHandle::from_raw(raw_dir) else {
        return;
    };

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
    if err != ERROR_SUCCESS || orig_dacl.is_null() {
        if !orig_sd.is_null() {
            // SAFETY: Allocated by `GetSecurityInfo`.
            unsafe {
                LocalFree(orig_sd);
            }
        }
        return;
    }

    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: 0,
        grfAccessMode: REVOKE_ACCESS,
        grfInheritance: 0,
        Trustee: windows_sys::Win32::Security::Authorization::TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid_ptr.cast(),
        },
    };
    let mut new_dacl: *mut ACL = ptr::null_mut();
    // SAFETY: Removing ACEs matching `sid_ptr` from `orig_dacl`.
    let merge_err = unsafe { SetEntriesInAclW(1, &entry, orig_dacl, &mut new_dacl) };
    if merge_err == ERROR_SUCCESS && !new_dacl.is_null() {
        // SAFETY: Writing updated DACL back to directory handle.
        let _ = unsafe {
            SetSecurityInfo(
                dir.as_raw(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                new_dacl,
                ptr::null_mut(),
            )
        };
    }
    // SAFETY: Releasing `LocalAlloc` buffers returned by Win32 security APIs.
    unsafe {
        if !new_dacl.is_null() {
            LocalFree(new_dacl.cast());
        }
        LocalFree(orig_sd);
    }
}

fn apply_low_sandbox_permissions(root: &Path) -> Result<(), String> {
    // Grant inheritable access only to the current user's SID (not all Authenticated Users).
    let mut user_sid = get_current_user_sid()?;
    grant_sid_on_directory(
        root,
        user_sid.as_mut_ptr().cast(),
        TRUSTEE_IS_USER,
        FILE_ALL_ACCESS,
        true,
    )
}

/// Ensures `path` and its `AppData\Local\Temp` + `AppData\Roaming` directories
/// exist. When `apply_low_label` is true, grants only the current user SID
/// inheritable access and labels the root directory `Low` (`NO_WRITE_UP`),
/// refusing drive roots, system subtrees, and user profile roots.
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
    pub created_new: bool,
    granted_dirs: Vec<PathBuf>,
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
        let mut created_new = false;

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
        } else {
            created_new = true;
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
            created_new,
            granted_dirs: Vec::new(),
        })
    }

    pub fn grant_read_dir(&mut self, raw_path: &str) -> Result<String, String> {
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
        self.granted_dirs.push(abs.clone());
        Ok(abs.to_string_lossy().into_owned())
    }

    pub fn grant_full_dir(&mut self, raw_path: &str) -> Result<(), String> {
        let abs = resolve_absolute_dir(raw_path)?;
        if is_protected_system_path(&abs) {
            return Err(format!(
                "Refusing to modify ACL on protected path: {}",
                abs.display()
            ));
        }
        grant_sid_on_directory(&abs, self.sid, TRUSTEE_IS_UNKNOWN, FILE_ALL_ACCESS, false)?;
        self.granted_dirs.push(abs);
        Ok(())
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        if self.cleanup_on_drop && self.created_new {
            if !self.sid.is_null() {
                for dir in &self.granted_dirs {
                    revoke_sid_on_directory(dir, self.sid);
                }
            }
            let wide_name = to_wide_null(&self.name);
            // SAFETY: Best-effort cleanup of a profile created during this run.
            unsafe {
                DeleteAppContainerProfile(wide_name.as_ptr());
            }
        }
        if !self.sid.is_null() {
            // SAFETY: `sid` was returned by `CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`.
            unsafe {
                FreeSid(self.sid);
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
    fn protects_system_subtrees_prefixes_and_profile_roots() {
        assert!(is_protected_system_path(Path::new(r"C:\")));
        assert!(is_protected_system_path(Path::new(r"C:\Windows")));
        assert!(is_protected_system_path(Path::new(r"C:/Windows")));
        assert!(is_protected_system_path(Path::new(r"C:\Windows\.")));
        assert!(is_protected_system_path(Path::new(r"\\?\C:\Windows")));
        assert!(is_protected_system_path(Path::new(
            r"C:\Windows\System32\drivers"
        )));
        assert!(is_protected_system_path(Path::new(r"C:\Program Files")));
        assert!(is_protected_system_path(Path::new(
            r"C:\Program Files\SomeApp"
        )));
        assert!(is_protected_system_path(Path::new(
            r"C:\Program Files (x86)\Tool"
        )));
        assert!(is_protected_system_path(Path::new(r"C:\ProgramData\Foo")));
        assert!(is_protected_system_path(Path::new(r"C:\Users")));
        assert!(is_protected_system_path(Path::new(r"C:\Users\ali")));
        assert!(is_protected_system_path(Path::new(r"\\server\share")));
        assert!(is_protected_system_path(Path::new(r"\\?\UNC\server\share")));
        assert!(is_protected_system_path(Path::new(
            r"\\server\share\sandbox"
        )));
        assert!(is_protected_system_path(Path::new(
            r"\\localhost\C$\Windows"
        )));
        assert!(is_protected_system_path(Path::new(
            r"\\localhost\ADMIN$\System32"
        )));
        assert!(is_protected_system_path(Path::new(
            r"\\localhost\Users\ali"
        )));
        assert!(is_protected_system_path(Path::new(
            r"\\127.0.0.1\C$\Users\ali"
        )));
        assert!(is_protected_system_path(Path::new(
            r"\\?\UNC\localhost\C$\Windows"
        )));

        if let Ok(host) = std::env::var("COMPUTERNAME")
            && !host.is_empty()
        {
            assert!(is_protected_system_path(Path::new(&format!(
                r"\\{host}\C$\Windows"
            ))));
        }

        if let Ok(up) = std::env::var("USERPROFILE") {
            let up_path = Path::new(&up);
            assert!(is_protected_system_path(up_path));
            assert!(is_protected_system_path(&up_path.join("Desktop")));
            assert!(is_protected_system_path(&up_path.join("Documents")));
            assert!(is_protected_system_path(&up_path.join(".ssh")));
            assert!(is_protected_system_path(&up_path.join(r".ssh\keys")));
            assert!(is_protected_system_path(&up_path.join(r".gnupg\keys")));
            assert!(is_protected_system_path(&up_path.join(r".aws\cli")));
            assert!(is_protected_system_path(&up_path.join("AppData")));
            assert!(is_protected_system_path(&up_path.join(r"AppData\Local")));
            assert!(is_protected_system_path(&up_path.join(r"AppData\Roaming")));
            assert!(is_protected_system_path(
                &up_path.join(r"AppData\Roaming\Microsoft")
            ));
            assert!(is_protected_system_path(
                &up_path.join(r"AppData\Local\Microsoft")
            ));
            assert!(is_protected_system_path(
                &up_path.join(r"AppData\Local\Temp")
            ));
            assert!(is_protected_system_path(
                &up_path.join(r"AppData\Local\Temp2\box")
            ));
            assert!(is_protected_system_path(&up_path.join(
                r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
            )));
            assert!(is_protected_system_path(&up_path.join(
                r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\sub"
            )));
            // Isolated subdirectories under profile/temp remain allowed.
            assert!(!is_protected_system_path(
                &up_path.join(r"Desktop\Clean\mybox")
            ));
            assert!(!is_protected_system_path(
                &up_path.join(r"AppData\Local\Temp\bs_test")
            ));
        }

        assert!(!is_protected_system_path(Path::new(r"C:\Sandbox\Box1")));

        for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
            if let Ok(od) = std::env::var(var)
                && !od.is_empty()
            {
                let od_path = Path::new(&od);
                assert!(is_protected_system_path(od_path));
                assert!(is_protected_system_path(&od_path.join("Desktop")));
                assert!(is_protected_system_path(&od_path.join("Documents")));
                assert!(is_protected_system_path(&od_path.join("Pictures")));
                assert!(!is_protected_system_path(
                    &od_path.join(r"Documents\Clean\mybox")
                ));
            }
        }
    }

    #[test]
    fn protects_onedrive_roots_and_redirected_children_exact() {
        let roots = vec![r"C:\Users\ali\OneDrive".to_string()];
        assert!(is_protected_onedrive_dir(
            &canonical_string_normalize(r"C:\Users\ali\OneDrive"),
            &roots
        ));
        assert!(is_protected_onedrive_dir(
            &canonical_string_normalize(r"C:\Users\ali\OneDrive\Desktop"),
            &roots
        ));
        assert!(is_protected_onedrive_dir(
            &canonical_string_normalize(r"C:\Users\ali\OneDrive\Documents"),
            &roots
        ));
        assert!(is_protected_onedrive_dir(
            &canonical_string_normalize(r"C:\Users\ali\OneDrive\Pictures"),
            &roots
        ));
        assert!(!is_protected_onedrive_dir(
            &canonical_string_normalize(r"C:\Users\ali\OneDrive\Documents\Clean\mybox"),
            &roots
        ));
        assert!(!is_protected_onedrive_dir(
            &canonical_string_normalize(r"C:\Users\ali\OneDrive\Sandbox\mybox"),
            &roots
        ));
    }

    #[test]
    fn canonicalize_with_ancestors_resolves_missing_tail_and_junction() {
        let missing_sub = std::env::temp_dir()
            .join(format!("bs_anc_test_{}", std::process::id()))
            .join("nested_missing");
        let resolved =
            canonicalize_with_ancestors(&missing_sub).expect("temp dir ancestor should resolve");
        let resolved_norm = canonical_string_normalize(&resolved.to_string_lossy());
        assert!(resolved_norm.ends_with("\\nested_missing"));

        let base = std::env::temp_dir().join(format!("bs_junc_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create temp test dir");
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let junc = self.0.join("win_junc");
                let _ = fs::remove_dir(&junc);
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(base.clone());

        let junc = base.join("win_junc");
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let status = std::process::Command::new("cmd.exe")
            .args(["/c", "mklink", "/J", &junc.to_string_lossy(), &sys_root])
            .status()
            .expect("invoke mklink");
        assert!(status.success(), "mklink /J failed");

        assert!(is_protected_system_path(&junc.join("nonexistent_sub")));
        assert!(is_protected_system_path(
            &junc.join(r"nonexistent_sub\deeper")
        ));
    }

    #[test]
    fn canonical_normalize_strips_extended_prefixes() {
        assert_eq!(
            canonical_string_normalize(r"\\?\C:\Windows\"),
            "c:\\windows"
        );
        assert_eq!(
            canonical_string_normalize(r"\\.\C:/Windows/"),
            "c:\\windows"
        );
        assert_eq!(
            canonical_string_normalize(r"\\?\UNC\server\share\"),
            "\\\\server\\share"
        );
    }
}
