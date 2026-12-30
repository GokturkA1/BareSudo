use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    ATTACH_PARENT_PROCESS, AttachConsole, FreeConsole, GetConsoleWindow, GetStdHandle,
    STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler, SetStdHandle,
};
use windows_sys::Win32::System::Environment::CreateEnvironmentBlock;
use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetExitCodeProcess, INFINITE,
    PROCESS_INFORMATION, STARTUPINFOW, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NO_CONSOLE, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};

use crate::cli::{RunOptions, build_stage1_args};
use crate::token::{acquire_target_token, open_current_process_token};
use crate::win32::{
    OwnedEnvBlock, OwnedHandle, get_current_dir_string, get_module_path,
    is_current_process_elevated, last_error, to_wide_null,
};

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
        // Stage 1 launched via Stage 0 `ShellExecuteExW("runas")`: detach any
        // hidden/auto-allocated console and attach to Stage 0's console so output
        // appears inline in the caller's terminal tab (matches MinSudo).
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

    // Direct Stage 1 invocation (already elevated): never call FreeConsole(),
    // so redirected stdout/stderr pipes remain intact.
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
    // Ignore CTRL+C in the wrapper after creating the child process so the
    // child receives CTRL+C normally without prematurely terminating BareSudo.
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

fn create_env_block(
    target_token: &OwnedHandle,
    inherit_env: bool,
) -> Result<OwnedEnvBlock, String> {
    let mut raw_env: *mut c_void = ptr::null_mut();
    let (token_for_env, inherit_flag) = if inherit_env {
        let current = open_current_process_token(MAXIMUM_ALLOWED)?;
        // SAFETY: Building an environment block inheriting the caller's environment.
        let ok = unsafe { CreateEnvironmentBlock(&mut raw_env, current.as_raw(), 1) };
        if ok == 0 {
            return Err(last_error("CreateEnvironmentBlock(inherit)"));
        }
        return OwnedEnvBlock::from_raw(raw_env)
            .ok_or_else(|| "CreateEnvironmentBlock returned null".to_string());
    } else {
        (target_token.as_raw(), 0)
    };

    // SAFETY: Building a clean (bare) environment block for the target token only.
    let ok = unsafe { CreateEnvironmentBlock(&mut raw_env, token_for_env, inherit_flag) };
    if ok == 0 {
        return Err(last_error("CreateEnvironmentBlock(clean)"));
    }
    OwnedEnvBlock::from_raw(raw_env)
        .ok_or_else(|| "CreateEnvironmentBlock returned null".to_string())
}

fn run_stage1(opts: &RunOptions, work_dir: &str) -> Result<i32, String> {
    ensure_console_attached(opts.attach_parent, opts.verbose);

    if opts.verbose {
        let env_mode = if opts.inherit_env {
            "inherited"
        } else {
            "clean"
        };
        eprintln!("[Info] Stage 1 (elevated)");
        eprintln!("[Info] Token: {}", opts.token_source.label());
        eprintln!("[Info] Environment: {env_mode}");
        eprintln!("[Info] WorkDir: {work_dir}");
        eprintln!("[Info] Command: {}", opts.command);
    }

    let acquired = acquire_target_token(&opts.token_source, opts.privileged)?;
    let env_block = create_env_block(&acquired.handle, opts.inherit_env)?;

    let mut cmd_wide = to_wide_null(&opts.command);
    let cwd_wide = if work_dir.is_empty() {
        None
    } else {
        Some(to_wide_null(work_dir))
    };

    // SAFETY: `STARTUPINFOW` is a plain Win32 C struct where zero-initialization is valid.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    // SAFETY: `PROCESS_INFORMATION` is a plain Win32 C out-struct where zero-initialization is valid.
    let mut proc_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // SAFETY: `cmd_wide` is mutable and NUL-terminated; `env_block` is a valid Unicode
    // environment block; `acquired.handle` is a primary token (and SYSTEM impersonation
    // remains active via `acquired` if needed for `SeAssignPrimaryTokenPrivilege`).
    let ok = unsafe {
        CreateProcessAsUserW(
            acquired.handle.as_raw(),
            ptr::null(),
            cmd_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            CREATE_UNICODE_ENVIRONMENT,
            env_block.as_ptr(),
            cwd_wide.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            &startup,
            &mut proc_info,
        )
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
    let params = build_stage1_args(opts, work_dir);

    if opts.verbose {
        let env_mode = if opts.inherit_env {
            "inherited"
        } else {
            "clean"
        };
        eprintln!("[Info] Stage 0 (non-elevated)");
        eprintln!("[Info] Token: {}", opts.token_source.label());
        eprintln!("[Info] Environment: {env_mode}");
        eprintln!("[Info] WorkDir: {work_dir}");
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

    if is_current_process_elevated()? {
        run_stage1(opts, &work_dir)
    } else {
        run_stage0(opts, &work_dir)
    }
}
