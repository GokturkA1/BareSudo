# BareSudo

`baresudo` is a Rust rewrite and improvement of `MinSudo` (from `NanaRun`) for Windows. It launches processes inline inside the caller's existing console/Windows Terminal tab under an elevated token (`Admin`, `SYSTEM`, `TrustedInstaller`, a Windows service token, or an existing process token) with a **bare (non-inherited) environment block by default**.

It fixes three bugs found in `MinSudo.cpp` (`NanaRun`):
1. **Environment leak (`CreateEnvironmentBlock`)**: `MinSudo` passed `(CurrentProcessTokenHandle, TRUE)`, leaking the caller's user variables and `USERPROFILE`. `BareSudo` defaults to `(TargetTokenHandle, FALSE)` (clean target profile, e.g. `C:\Windows\System32\config\systemprofile` for `SYSTEM`/`TrustedInstaller`) with opt-in `--InheritEnv` (`-IE`).
2. **Root `WorkDir` truncation**: `MinSudo` stripped the trailing `\` unconditionally, turning `C:\` into `C:` (drive-relative instead of root) and risking UB on empty strings. `BareSudo` preserves drive roots (`C:\`) and UNC roots (`\\server\share\`).
3. **Blind `FreeConsole`/`AttachConsole`**: `MinSudo` unconditionally freed its console and ignored `AttachConsole`'s return value. `BareSudo` attaches to the parent console only when needed (`GetConsoleWindow() == NULL`), checks the return value, and leaves redirected pipes untouched.

Additional improvements over `MinSudo`:
- Propagates the child process exit code via `GetExitCodeProcess` (instead of always returning `0`).
- Rejects unknown options even when paired with other flags or a command.
- Rejects conflicting token source options instead of silently letting map iteration order decide.
- Supports `--` as an end-of-options separator so child arguments starting with `-` or `/` pass verbatim.
- Extends token selection beyond `Admin`/`SYSTEM`/`TrustedInstaller` with `--Service=[Name]` and `--Pid=[PID]`.

## Inputs

Command-line arguments following `MinSudo` conventions (`-`, `--`, `/` prefixes; case-insensitive option names; `=` or `:` value separators; `--` stops option parsing):

- `--NoLogo`, `-NoL`: Suppress banner output.
- `--Verbose`, `-V`: Print stage, token source, environment mode, working directory, and target command diagnostics.
- `--WorkDir=[Path]`, `-WD=[Path]`: Working directory (defaults to caller's current directory). Preserves drive and UNC roots.
- `--Admin`, `--Administrator`, `-A`: Run as elevated Administrator (default).
- `--System`, `-S`: Run as `NT AUTHORITY\SYSTEM` (`lsass.exe` token, fallback `winlogon.exe` in active session).
- `--TrustedInstaller`, `-TI`: Run as `NT SERVICE\TrustedInstaller` (starts the service if stopped).
- `--Service=[Name]`, `-Svc=[Name]`: Run with the token of the specified Windows service (starts it if stopped).
- `--Pid=[PID]`: Run with the token of the specified positive integer process ID.
- `--Privileged`, `-P`: Enable all privileges on the target token.
- `--InheritEnv`, `-IE`: Opt in to inherit the caller's environment block instead of creating a fresh one for the target token.
- `--Version`, `-Ver`: Print `BareSudo <version>` and exit `0`.
- `/?`, `-H`, `--Help`: Print banner (unless `--NoLogo`) and usage text, then exit `0`.

If no command is given (and neither `--Help`, `--Version`, nor an error applies), defaults to `cmd.exe`.

## Outputs

- **Banner** (printed to `stdout` unless `--NoLogo` or `--Version`):
  ```text
  BareSudo 0.1.0
  Minimal elevated launcher with a clean environment by default.

  ```
- **`--Version` / `-Ver`** (`stdout`, exit `0`):
  `BareSudo 0.1.0`
- **`/?` / `-H` / `--Help`** (`stdout`, exit `0`):
  Usage text documenting all options, notes, and example.
- **Execution mode**:
  - **Stage 0 (non-elevated)**: Re-launches `baresudo.exe` via `ShellExecuteExW("runas")` with `SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE`, passing normalized options and the verbatim command tail. Ignores `CTRL+C` after launch so `CTRL+C` goes to the child. Waits for completion and exits with Stage 1's exit code.
  - **Stage 1 (elevated)**: Attaches to the parent console only if no console window is present, obtains/duplicates the requested primary token, sets `TokenSessionId` to the active WTS session, enables all privileges if `--Privileged`, builds the environment block (`TargetToken, FALSE` by default; `CurrentToken, TRUE` if `--InheritEnv`), launches via `CreateProcessAsUserW` with `CREATE_UNICODE_ENVIRONMENT`, ignores `CTRL+C` after spawn, waits for the child, and exits with the child's exit code.
- **Exit codes**:
  - `0`: `--Help` / `--Version` succeeded, or child exited with `0`.
  - `2`: Invalid CLI arguments (unknown option, conflicting token flags, missing/invalid option value).
  - `1`: Runtime failure (`ShellExecuteExW`, token acquisition, environment creation, `CreateProcessAsUserW`, etc.).
  - `<child exit code>`: When the child process runs and terminates normally.

## Errors

All CLI and runtime errors are written to `stderr` prefixed with `[Error] `.

- Unknown option: `[Error] Unknown option: <flag>. (Use '/?', '-H', or '--Help' for usage.)` (exit `2`)
- Conflicting token flags: `[Error] Only one token source may be specified (--Admin, --System, --TrustedInstaller, --Service, or --Pid). (Use '/?', '-H', or '--Help' for usage.)` (exit `2`)
- Missing/empty `--WorkDir`: `[Error] Option <flag> requires a non-empty value. (Use '/?', '-H', or '--Help' for usage.)` (exit `2`)
- Missing/empty `--Service`: `[Error] Option <flag> requires a non-empty value. (Use '/?', '-H', or '--Help' for usage.)` (exit `2`)
- Invalid `--Pid`: `[Error] Option <flag> requires a valid positive integer PID. (Use '/?', '-H', or '--Help' for usage.)` (exit `2`)
- Runtime Win32 failures include the failing API name and Win32 error code (exit `1`).

## Out of scope

- GUI application (this is a CLI tool only; no `NSudoLG`-style window).
- Non-Windows operating systems.
- Bypassing UAC prompts (`requestedExecutionLevel` remains `asInvoker`; elevation uses standard `runas`).
- Multilingual translation resource tables (English-only CLI output).
- Creating or modifying user/system PowerShell profiles (`oh-my-posh`, `$PROFILE`) automatically.

## Open questions

None currently. Optional future additions (such as custom `--Env=KEY=VAL` overrides or `--Unset=KEY`) can be added after v0.1.0 is verified.
