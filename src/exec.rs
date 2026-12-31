use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    ATTACH_PARENT_PROCESS, AttachConsole, FreeConsole, GetConsoleWindow, GetStdHandle,
    STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler, SetStdHandle,
};
use windows_sys::Win32::System::Environment::CreateEnvironmentBlock;
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, STARTUPINFOEXW, STARTUPINFOW, UpdateProcThreadAttribute,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NO_CONSOLE, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};

use crate::cli::{RunOptions, build_stage1_args};
use crate::env::EnvMap;
use crate::sandbox::{AppContainerProfile, prepare_profile_dirs};
use crate::token::{acquire_target_token, open_current_process_token};
use crate::win32::{
    OwnedEnvBlock, OwnedHandle, get_current_dir_string, get_module_path,
    is_current_process_elevated, last_error, to_wide_null,
};

// `SE_GROUP_ENABLED` = 0x0000_0004
const SE_GROUP_ENABLED_U32: u32 = 4;

// Minimal OS baseline variables passed to AppContainer children when `--InheritEnv`
// is not specified, preventing `HKCU\Environment` secrets from entering the env block.
const APP_CONTAINER_ENV_ALLOWLIST: &[&str] = &[
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "OS",
    "Path",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "NUMBER_OF_PROCESSORS",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "DriverData",
    "PSModulePath",
    "PUBLIC",
    "ALLUSERSPROFILE",
    "COMPUTERNAME",
    "USERNAME",
    "USERDOMAIN",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
];

/// Collects valid, deduplicated, inheritable standard handles (`stdin`/`stdout`/`stderr`)
/// so `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` prevents leaking unrelated caller handles.
fn collect_inheritable_std_handles() -> Vec<HANDLE> {
    let mut handles: Vec<HANDLE> = Vec::with_capacity(3);
    for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: Querying standard handle is always safe.
        let h = unsafe { GetStdHandle(id) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            continue;
        }
        let mut flags = 0u32;
        // SAFETY: Checking `HANDLE_FLAG_INHERIT` on a non-null handle.
        let ok = unsafe { GetHandleInformation(h, &mut flags) };
        if ok != 0 && (flags & HANDLE_FLAG_INHERIT) != 0 && !handles.contains(&h) {
            handles.push(h);
        }
    }
    handles
}

fn rebind_console_std_handles() {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };

    let conin = to_wide_null("CONIN$");
    // SAFETY: Opens the newly attached console input buffer with inheritable handle.
    let h_in = unsafe {
        CreateFileW(
            conin.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if !h_in.is_null() && h_in != INVALID_HANDLE_VALUE {
        // SAFETY: `h_in` is a valid console input handle.
        unsafe {
            SetStdHandle(STD_INPUT_HANDLE, h_in);
        }
    }

    let conout = to_wide_null("CONOUT$");
    // SAFETY: Opens the newly attached console output buffer with inheritable handle.
    let h_out = unsafe {
        CreateFileW(
            conout.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if !h_out.is_null() && h_out != INVALID_HANDLE_VALUE {
        // SAFETY: `h_out` is a valid console output handle.
        unsafe {
            SetStdHandle(STD_OUTPUT_HANDLE, h_out);
            SetStdHandle(STD_ERROR_HANDLE, h_out);
        }
    }
}

fn ensure_console_attached(attach_parent: bool, verbose: bool) {
    if attach_parent {
        // SAFETY: `FreeConsole` safely detaches this process from any console it holds.
        let _ = unsafe { FreeConsole() };
        // SAFETY: `AttachConsole` attaches to the parent process console if one exists.
        let ok = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
        if ok != 0 {
            rebind_console_std_handles();
        } else if verbose {
            eprintln!(
                "[Info] {}",
                last_error("AttachConsole(ATTACH_PARENT_PROCESS)")
            );
        }
        return;
    }

    // SAFETY: Console window/handle queries are always safe on Windows.
    let has_window = unsafe { !GetConsoleWindow().is_null() };
    if has_window {
        return;
    }

    // SAFETY: Querying standard output handle.
    let stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let has_stdout = !stdout.is_null() && stdout != INVALID_HANDLE_VALUE;
    if has_stdout {
        return;
    }

    // SAFETY: Attaching to parent process console if one exists.
    let ok = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
    if ok != 0 {
        rebind_console_std_handles();
    } else if verbose {
        eprintln!(
            "[Info] {}",
            last_error("AttachConsole(ATTACH_PARENT_PROCESS)")
        );
    }
}

fn ignore_ctrl_c() {
    // SAFETY: Passing `None` with `TRUE` sets the process-level ignore handler.
    unsafe {
        SetConsoleCtrlHandler(None, 1);
    }
}

fn wait_and_exit_code(process: &OwnedHandle) -> Result<i32, String> {
    // SAFETY: `process` is a valid process handle.
    let _ = unsafe { WaitForSingleObject(process.as_raw(), INFINITE) };
    let mut code = 0u32;
    // SAFETY: `code` is a valid out-param for `GetExitCodeProcess`.
    let ok = unsafe { GetExitCodeProcess(process.as_raw(), &mut code) };
    if ok == 0 {
        return Err(last_error("GetExitCodeProcess"));
    }
    Ok(code as i32)
}

fn create_raw_env_block(
    target_token: &OwnedHandle,
    inherit_env: bool,
) -> Result<OwnedEnvBlock, String> {
    let mut raw_env: *mut c_void = ptr::null_mut();
    if inherit_env {
        let current = open_current_process_token(MAXIMUM_ALLOWED)?;
        // SAFETY: Building an environment block inheriting the caller's environment.
        let ok = unsafe { CreateEnvironmentBlock(&mut raw_env, current.as_raw(), 1) };
        if ok == 0 {
            return Err(last_error("CreateEnvironmentBlock(inherit)"));
        }
        return OwnedEnvBlock::from_raw(raw_env)
            .ok_or_else(|| "CreateEnvironmentBlock returned null".to_string());
    }

    // SAFETY: Building a clean (bare) environment block for the target token only.
    let ok = unsafe { CreateEnvironmentBlock(&mut raw_env, target_token.as_raw(), 0) };
    if ok == 0 {
        return Err(last_error("CreateEnvironmentBlock(clean)"));
    }
    OwnedEnvBlock::from_raw(raw_env)
        .ok_or_else(|| "CreateEnvironmentBlock returned null".to_string())
}

fn create_kill_on_close_job() -> Result<OwnedHandle, String> {
    // SAFETY: Creating an anonymous Job Object.
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    let job = OwnedHandle::from_raw(raw).ok_or_else(|| last_error("CreateJobObjectW"))?;

    // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is valid when zero-initialized.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

    // SAFETY: `limits` matches `size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()`.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("SetInformationJobObject"));
    }
    Ok(job)
}

struct OwnedAttrList(Vec<u8>);

impl OwnedAttrList {
    fn new(count: u32) -> Result<Self, String> {
        let mut size = 0usize;
        // SAFETY: First call queries required attribute list buffer size.
        unsafe {
            InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut size);
        }
        if size == 0 {
            return Err(last_error("InitializeProcThreadAttributeList(size)"));
        }
        let mut buf = vec![0u8; size];
        // SAFETY: `buf` holds at least `size` bytes.
        let ok = unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &mut size)
        };
        if ok == 0 {
            return Err(last_error("InitializeProcThreadAttributeList"));
        }
        Ok(Self(buf))
    }

    fn set_job(&mut self, job_handle: &mut HANDLE) -> Result<(), String> {
        // SAFETY: `job_handle` lives until `CreateProcess*` returns.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.0.as_mut_ptr().cast(),
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                (job_handle as *mut HANDLE).cast(),
                std::mem::size_of::<HANDLE>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(last_error("UpdateProcThreadAttribute(JOB_LIST)"));
        }
        Ok(())
    }

    fn set_security_capabilities(
        &mut self,
        caps: &mut SECURITY_CAPABILITIES,
    ) -> Result<(), String> {
        // SAFETY: `caps` and its referenced SIDs live until `CreateProcessW` returns.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.0.as_mut_ptr().cast(),
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (caps as *mut SECURITY_CAPABILITIES).cast(),
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(last_error(
                "UpdateProcThreadAttribute(SECURITY_CAPABILITIES)",
            ));
        }
        Ok(())
    }

    fn set_handle_list(&mut self, handles: &mut [HANDLE]) -> Result<(), String> {
        if handles.is_empty() {
            return Ok(());
        }
        // SAFETY: `handles` slice lives until `CreateProcess*` returns.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.0.as_mut_ptr().cast(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_mut_ptr().cast(),
                std::mem::size_of_val(handles),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(last_error("UpdateProcThreadAttribute(HANDLE_LIST)"));
        }
        Ok(())
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for OwnedAttrList {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            // SAFETY: List was successfully initialized by `InitializeProcThreadAttributeList`.
            unsafe {
                DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast());
            }
        }
    }
}

fn run_app_container(opts: &RunOptions, ac_name: &str) -> Result<i32, String> {
    let mut ac = AppContainerProfile::create_or_open(ac_name, opts.allow_net, opts.cleanup_ac)?;

    let profile_dir = if let Some(prof) = &opts.profile {
        let dir = prepare_profile_dirs(prof, false)?;
        ac.grant_full_dir(&dir)?;
        if !ac.folder_path.is_empty() {
            let temp = format!("{}\\Temp", ac.folder_path);
            let _ = std::fs::create_dir_all(&temp);
        }
        dir
    } else if !ac.folder_path.is_empty() {
        let temp = format!("{}\\Temp", ac.folder_path);
        let _ = std::fs::create_dir_all(&temp);
        ac.folder_path.clone()
    } else {
        String::new()
    };

    for share in &opts.share_dirs {
        let granted = ac.grant_read_dir(share)?;
        if opts.verbose {
            eprintln!("[Info] ShareDir (RX): {granted}");
        }
    }

    let work_dir = match &opts.work_dir {
        Some(dir) if !dir.is_empty() => dir.clone(),
        _ => profile_dir.clone(),
    };

    if opts.verbose {
        let net = if opts.allow_net {
            "internetClient (no LAN/private network)"
        } else {
            "blocked"
        };
        eprintln!("[Info] Mode: AppContainer");
        eprintln!(
            "[Info] AppContainer: {} ({}, created_new={})",
            ac.name, ac.sid_string, ac.created_new
        );
        eprintln!("[Info] Folder: {}", ac.folder_path);
        eprintln!("[Info] Network: {net}");
        eprintln!(
            "[Info] CleanupOnExit: {}",
            ac.cleanup_on_drop && ac.created_new
        );
        if ac.cleanup_on_drop && !ac.created_new {
            eprintln!(
                "[Info] Note: --CleanupAC will not delete pre-existing AppContainer profile '{}'.",
                ac.name
            );
        }
        eprintln!("[Info] Job: kill-on-close");
        eprintln!("[Info] WorkDir: {work_dir}");
        eprintln!("[Info] Command: {}", opts.command);
    }

    let current_token = open_current_process_token(MAXIMUM_ALLOWED)?;
    let raw_env = create_raw_env_block(&current_token, opts.inherit_env)?;
    // SAFETY: `raw_env` points to a valid double-NUL-terminated UTF-16 block.
    let parsed_env = unsafe { EnvMap::from_utf16_block(raw_env.as_ptr().cast()) };
    let mut env_map = if opts.inherit_env {
        parsed_env
    } else {
        parsed_env.filter_allowlist(APP_CONTAINER_ENV_ALLOWLIST)
    };
    if !profile_dir.is_empty() {
        if opts.profile.is_some() {
            // Keep `LOCALAPPDATA`/`TEMP`/`TMP` untouched so Windows redirects them
            // into the real `Packages\<name>\AC\Temp` directory created above.
            env_map.apply_profile_no_local(&profile_dir);
        } else {
            env_map.set("USERPROFILE", &profile_dir);
        }
    }
    env_map.set("__COMPAT_LAYER", "RunAsInvoker");
    env_map.apply_overrides(&opts.env_overrides);
    let custom_env_block = env_map.to_utf16_block();

    let mut caps_vec: Vec<SID_AND_ATTRIBUTES> = Vec::new();
    if let Some(ref inet_sid) = ac._internet_sid {
        caps_vec.push(SID_AND_ATTRIBUTES {
            Sid: inet_sid.as_ptr() as *mut c_void,
            Attributes: SE_GROUP_ENABLED_U32,
        });
    }

    let mut sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: ac.sid,
        Capabilities: if caps_vec.is_empty() {
            ptr::null_mut()
        } else {
            caps_vec.as_mut_ptr()
        },
        CapabilityCount: caps_vec.len() as u32,
        Reserved: 0,
    };

    let job = create_kill_on_close_job()?;
    let mut job_handle = job.as_raw();
    let mut std_handles = collect_inheritable_std_handles();
    let attr_count = 2 + u32::from(!std_handles.is_empty());
    let mut attrs = OwnedAttrList::new(attr_count)?;
    attrs.set_security_capabilities(&mut sec_caps)?;
    attrs.set_job(&mut job_handle)?;
    let inherit_handles = if std_handles.is_empty() {
        0
    } else {
        attrs.set_handle_list(&mut std_handles)?;
        1
    };

    // SAFETY: `STARTUPINFOEXW` and `PROCESS_INFORMATION` are valid when zero-initialized.
    let mut startup_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup_ex.lpAttributeList = attrs.as_mut_ptr();
    // SAFETY: `PROCESS_INFORMATION` is a plain Win32 C out-struct.
    let mut proc_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let mut cmd_wide = to_wide_null(&opts.command);
    let cwd_wide = if work_dir.is_empty() {
        None
    } else {
        Some(to_wide_null(&work_dir))
    };

    // SAFETY: `cmd_wide` is mutable NUL-terminated; `custom_env_block` is sorted double-NUL UTF-16;
    // `startup_ex` references live `sec_caps`, `caps_vec`, `ac.sid`, `job_handle`, and `std_handles`.
    let ok = unsafe {
        CreateProcessW(
            ptr::null(),
            cmd_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            inherit_handles,
            CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            custom_env_block.as_ptr().cast(),
            cwd_wide.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            &startup_ex.StartupInfo,
            &mut proc_info,
        )
    };
    if ok == 0 {
        return Err(last_error("CreateProcessW(AppContainer)"));
    }

    ignore_ctrl_c();

    let _thread = OwnedHandle::from_raw(proc_info.hThread);
    let process = OwnedHandle::from_raw(proc_info.hProcess)
        .ok_or_else(|| "CreateProcessW returned null process handle".to_string())?;
    wait_and_exit_code(&process)
}

fn run_stage1(opts: &RunOptions, work_dir: &str) -> Result<i32, String> {
    ensure_console_attached(opts.attach_parent, opts.verbose);

    if let Some(ac_name) = &opts.app_container {
        return run_app_container(opts, ac_name);
    }

    let profile_dir = if let Some(sb) = &opts.sandbox {
        Some(prepare_profile_dirs(sb, true)?)
    } else if let Some(prof) = &opts.profile {
        Some(prepare_profile_dirs(prof, false)?)
    } else {
        None
    };

    if opts.verbose {
        let env_mode = if opts.inherit_env {
            "inherited"
        } else {
            "clean"
        };
        eprintln!("[Info] Stage 1 (direct/elevated)");
        eprintln!("[Info] Token: {}", opts.token_source.label());
        if opts.restricted {
            eprintln!("[Info] Restricted: true (DISABLE_MAX_PRIVILEGE)");
        }
        if let Some(il) = opts.integrity {
            eprintln!("[Info] Integrity: {}", il.as_str());
        }
        if let Some(prof) = &profile_dir {
            let label = if opts.sandbox.is_some() {
                "sandbox (Low label)"
            } else {
                "profile"
            };
            eprintln!("[Info] Profile: {prof} ({label})");
        }
        if opts.kill_on_close {
            eprintln!("[Info] Job: kill-on-close");
        }
        eprintln!("[Info] Environment: {env_mode}");
        eprintln!("[Info] WorkDir: {work_dir}");
        eprintln!("[Info] Command: {}", opts.command);
    }

    let acquired = acquire_target_token(
        &opts.token_source,
        opts.privileged,
        opts.restricted,
        opts.integrity,
    )?;

    let raw_env = create_raw_env_block(&acquired.handle, opts.inherit_env)?;
    let custom_env_block =
        if profile_dir.is_some() || opts.sandbox.is_some() || !opts.env_overrides.is_empty() {
            // SAFETY: `raw_env` points to a valid double-NUL-terminated UTF-16 block.
            let mut env_map = unsafe { EnvMap::from_utf16_block(raw_env.as_ptr().cast()) };
            if let Some(prof) = &profile_dir {
                env_map.apply_profile(prof);
            }
            if opts.sandbox.is_some() {
                env_map.set("__COMPAT_LAYER", "RunAsInvoker");
            }
            env_map.apply_overrides(&opts.env_overrides);
            Some(env_map.to_utf16_block())
        } else {
            None
        };

    let env_ptr: *const c_void = match &custom_env_block {
        Some(buf) => buf.as_ptr().cast(),
        None => raw_env.as_ptr(),
    };

    let mut cmd_wide = to_wide_null(&opts.command);
    let cwd_wide = if work_dir.is_empty() {
        None
    } else {
        Some(to_wide_null(work_dir))
    };

    let mut creation_flags = CREATE_UNICODE_ENVIRONMENT;
    let _job = if opts.kill_on_close {
        Some(create_kill_on_close_job()?)
    } else {
        None
    };

    let mut std_handles = collect_inheritable_std_handles();
    let inherit_handles = i32::from(!std_handles.is_empty());
    let attr_count = u32::from(_job.is_some()) + u32::from(!std_handles.is_empty());

    let mut job_handle_storage: HANDLE;
    let mut attr_list = if attr_count > 0 {
        creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
        let mut list = OwnedAttrList::new(attr_count)?;
        if let Some(job) = &_job {
            job_handle_storage = job.as_raw();
            list.set_job(&mut job_handle_storage)?;
        }
        if !std_handles.is_empty() {
            list.set_handle_list(&mut std_handles)?;
        }
        Some(list)
    } else {
        None
    };

    // SAFETY: `PROCESS_INFORMATION` is a plain Win32 C out-struct where zero-initialization is valid.
    let mut proc_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = if let Some(attrs) = &mut attr_list {
        // SAFETY: `STARTUPINFOEXW` is valid when zero-initialized.
        let mut startup_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup_ex.lpAttributeList = attrs.as_mut_ptr();

        // SAFETY: `cmd_wide` is mutable NUL-terminated; `env_ptr` is a valid Unicode env block;
        // `acquired.handle` is a primary token; `startup_ex` holds a live attribute list.
        unsafe {
            CreateProcessAsUserW(
                acquired.handle.as_raw(),
                ptr::null(),
                cmd_wide.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                inherit_handles,
                creation_flags,
                env_ptr,
                cwd_wide.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                &startup_ex.StartupInfo,
                &mut proc_info,
            )
        }
    } else {
        // SAFETY: `STARTUPINFOW` is a plain Win32 C struct where zero-initialization is valid.
        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;

        // SAFETY: Same contract as above without extended attribute list.
        unsafe {
            CreateProcessAsUserW(
                acquired.handle.as_raw(),
                ptr::null(),
                cmd_wide.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                inherit_handles,
                creation_flags,
                env_ptr,
                cwd_wide.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                &startup,
                &mut proc_info,
            )
        }
    };

    if ok == 0 {
        return Err(last_error("CreateProcessAsUserW"));
    }

    ignore_ctrl_c();

    let _thread = OwnedHandle::from_raw(proc_info.hThread);
    let process = OwnedHandle::from_raw(proc_info.hProcess)
        .ok_or_else(|| "CreateProcessAsUserW returned null process handle".to_string())?;
    wait_and_exit_code(&process)
}

fn run_stage0(opts: &RunOptions, work_dir: &str) -> Result<i32, String> {
    let exe_path = get_module_path()?;

    // Resolve relative paths BEFORE crossing UAC, because the elevated Stage 1
    // process often starts in `C:\Windows\System32`.
    let mut stage1_opts = opts.clone();
    let abs_work_dir = if work_dir.is_empty() {
        String::new()
    } else {
        crate::sandbox::resolve_absolute_dir(work_dir)?
            .to_string_lossy()
            .into_owned()
    };
    if let Some(ref prof) = opts.profile {
        stage1_opts.profile = Some(
            crate::sandbox::resolve_absolute_dir(prof)?
                .to_string_lossy()
                .into_owned(),
        );
    }
    if let Some(ref sb) = opts.sandbox {
        stage1_opts.sandbox = Some(
            crate::sandbox::resolve_absolute_dir(sb)?
                .to_string_lossy()
                .into_owned(),
        );
    }
    stage1_opts.share_dirs = opts
        .share_dirs
        .iter()
        .map(|s| crate::sandbox::resolve_absolute_dir(s).map(|p| p.to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    let params = build_stage1_args(&stage1_opts, &abs_work_dir);

    if opts.verbose {
        let env_mode = if opts.inherit_env {
            "inherited"
        } else {
            "clean"
        };
        eprintln!("[Info] Stage 0 (non-elevated)");
        eprintln!("[Info] Token: {}", opts.token_source.label());
        eprintln!("[Info] Environment: {env_mode}");
        if opts.inherit_env {
            eprintln!(
                "[Info] Note: --InheritEnv across UAC inherits Stage 1's environment, not shell-local Stage 0 variables."
            );
        }
        eprintln!("[Info] WorkDir: {abs_work_dir}");
        eprintln!("[Info] Command: {}", opts.command);
    }

    let verb = to_wide_null("runas");
    let file = to_wide_null(&exe_path);
    let params_wide = to_wide_null(&params);

    // SAFETY: `SHELLEXECUTEINFOW` is a plain Win32 C struct where zero-initialization is valid.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params_wide.as_ptr();

    // SAFETY: All pointers in `info` remain alive for the `ShellExecuteExW` call.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        return Err(last_error("ShellExecuteExW"));
    }

    ignore_ctrl_c();

    let process = OwnedHandle::from_raw(info.hProcess as HANDLE)
        .ok_or_else(|| "ShellExecuteExW returned null process handle".to_string())?;
    wait_and_exit_code(&process)
}

pub fn execute(opts: &RunOptions) -> Result<i32, String> {
    let work_dir = match &opts.work_dir {
        Some(dir) if !dir.is_empty() => dir.clone(),
        _ => get_current_dir_string(),
    };

    if !opts.needs_elevation() || is_current_process_elevated()? {
        run_stage1(opts, &work_dir)
    } else {
        run_stage0(opts, &work_dir)
    }
}
