# BareSudo

A minimal Windows launcher written in Rust — a fork and complete Rust rewrite of [MinSudo](https://github.com/M2Team/NanaRun) with **TinyBox-inspired sandboxing** (from the same `M2Team/NanaRun` repository), **AppContainer read/write/network isolation**, a **bare (non-inherited) environment block by default**, extensible token sources, and integrity control.

`BareSudo` lets you run elevated console apps (`Admin`, `SYSTEM`, `TrustedInstaller`, service/PID tokens) inline inside a non-elevated console/Windows Terminal tab using standard UAC elevation (`ShellExecuteExW("runas")`) — or isolate untrusted CLI apps inside a **Low Integrity** or full **AppContainer** sandbox **without UAC** — with no credential cache, no custom Windows service, and no RPC/IPC daemon.

## System Requirements

- Supported OS: Windows 10 / 11 (Windows Vista+ APIs; Windows 8+ for `--AppContainer`)
- Supported Targets (4 Windows ABIs in CI):
  - `x86_64-pc-windows-msvc`
  - `i686-pc-windows-msvc`
  - `aarch64-pc-windows-msvc`
  - `x86_64-pc-windows-gnu`

## Installation

Each GitHub Release provides both **portable `.zip` archives** and **Inno Setup installers** (`-setup.exe`) for all 4 Windows targets:

- **Default install directory** (changeable in setup):
  - `x86_64` / `aarch64`: `C:\Program Files\BareSudo`
  - `i686` (x86 ABI): `C:\Program Files (x86)\BareSudo`
- **System `PATH`:** Optional checkbox (enabled by default) that adds the install directory to the Machine `PATH` (`REG_EXPAND_SZ` preserved) and removes it cleanly on uninstall.

## Comparison: `MinSudo` vs. `TinyBox` vs. `BareSudo`

| Feature / Behavior | `MinSudo` (`NanaRun`) | `TinyBox` (`NanaRun`) | `BareSudo` |
|---|---|---|---|
| Implementation | C++ (`Mile.Helpers`) | C++ (`Mile.Helpers`) | Rust (`windows-sys`) |
| Default environment | Inherits caller (`CurrentToken, TRUE`) — leaks `USERPROFILE` & user vars | Clean (`Token, FALSE`) + profile override | **Clean/bare** (`TargetToken, FALSE`); opt-in `--InheritEnv` / `-IE` |
| Env var overrides | — | Hardcoded profile paths + `RunAsInvoker` | **`--Env=KEY=VAL`** (repeatable, empty removes key) + **`--Profile=[Path]`** |
| Token sources | Admin, `SYSTEM`, `TrustedInstaller` | Current token only | Admin, **`Current`**, `SYSTEM`, `TrustedInstaller`, **`--Service=[Name]`**, **`--Pid=[PID]`** |
| Write isolation | — | `DISABLE_MAX_PRIVILEGE` + `Low` + `Authenticated Users` + `Low` SACL | **`--Restricted`**, **`--Integrity=[Level]`**, **`--Sandbox=[Path]`** (current user SID only; canonicalized subtree/profile guards) |
| **Read + network isolation** | — | — | **`--AppContainer=[Name]`** (blocks user file reads/writes & network by default; OS env allowlist; opt-in **`--AllowNet`**, read-only **`--ShareDir=[Path]`**, safe **`--CleanupAC`**) |
| Custom command in sandbox | — | `cmd.exe` only (`Startup.cmd`) | Any command (defaults to `cmd.exe`) |
| Handle inheritance | Unfiltered | Unfiltered | **`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`** (`stdin`/`stdout`/`stderr` only) |
| Kill-on-close Job Object | — | Always on (`PROC_THREAD_ATTRIBUTE_JOB_LIST`) | Opt-in **`--KillOnClose`** (`-K`), enabled by `--Sandbox` & `--AppContainer` |
| Root `WorkDir` (`C:\`) | Strips trailing `\` (`C:\` → `C:`) | Strips trailing `\` | Preserves drive (`C:\`) & UNC (`\\server\share\`) roots |
| Console attachment | Unconditional `FreeConsole()` | Runs directly (no elevation) | `--__AttachParent` + `CONIN$`/`CONOUT$` rebind for Stage 0 → 1; preserves pipes on direct Stage 1 |
| Exit code propagation | Always returns `0` | Propagates exit code | Propagates **full 32-bit** child exit code (e.g. `0xC0000142`), `2` on CLI error, `1` on runtime error |
| Option validation | Silently ignores unknown flags with other args | Single positional `[ProfileRoot]` | Rejects unknown/conflicting flags; supports `--` terminator |

## Security Note

`BareSudo` does **not** bypass UAC or escalate unprivileged accounts. `SYSTEM`, `TrustedInstaller`, `--Service`, and `--Pid` modes require an already-elevated Administrator token (or explicit UAC consent).

Important caveats to understand:
- **Handle inheritance:** child processes only receive deduplicated inheritable `stdin`/`stdout`/`stderr` handles via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
- **`--Sandbox`** primarily restricts **writes** (via `Low` integrity + `DISABLE_MAX_PRIVILEGE` + current-user-only folder grant + `NO_WRITE_UP` label). **Reads and network remain open**, and the child shares the caller's console.
- **`--AppContainer`** restricts **reads, writes, and network** by default (offline; opt-in `--AllowNet` and read-only `--ShareDir`), and passes only a minimal OS baseline **environment allowlist** (unless `--InheritEnv` is explicitly set). It is well suited for isolating CLI binaries you intentionally launch inside it, **not** a substitute for a full VM / Windows Sandbox against kernel or sandbox-escape exploits.
  - Because the child shares the caller's console, consider console input-injection risk if running hostile interactive binaries.
  - `--AllowNet` grants only the `internetClient` capability — **local/private network (LAN) devices are not reachable** by default.
  - Because Windows grants `ALL APPLICATION PACKAGES` read access to `HKCU\Environment` by default, AppContainer processes can still **read** (not write) `HKCU\Environment` via Registry APIs even though `BareSudo` strips user variables from the environment block. Do not store secrets in `HKCU\Environment`.
  - `--CleanupAC` deletes the AppContainer profile and revokes `S-1-15-2-...` ACEs added on `--ShareDir` / `--Profile` **only if this run created the profile**. Pre-existing profiles (and their ACEs) are left untouched to prevent accidental data loss.
- **Protected path guards (`--Sandbox` and `--ShareDir` / `--Profile`):** refuses drive roots, **all UNC paths** (`\\server\share\...`, including `\\?\UNC\...`), system subtrees (`Windows`, `Program Files`, `ProgramData`, and env equivalents), `C:\Users`, `C:\Users\<name>`, `%USERPROFILE%`, `%PUBLIC%`, exact matches on standard profile folders (`Desktop`, `Documents`, `Downloads`, `Pictures`, `Videos`, `Music`), full subtrees for `.ssh`, `.gnupg`, `.aws`, and `%USERPROFILE%\AppData` (with the sole exception of strict subdirectories under `%USERPROFILE%\AppData\Local\Temp`; the `Temp` root itself remains blocked), and exact matches on `OneDrive` / `OneDriveConsumer` / `OneDriveCommercial` roots and their `Desktop`, `Documents`, `Pictures` children. When a target path does not yet exist, its nearest existing ancestor is canonicalized before checking so junctions/symlinks to protected locations cannot be bypassed via missing subdirectories. Isolated subdirectories such as `Desktop\Clean\mybox` or `%TEMP%\bs_test` remain allowed.
- **Upgrading from `v0.3.0` or earlier (`--Sandbox` ACL):** earlier releases granted `Authenticated Users` access on sandbox directories instead of only the current user SID. Inspect existing sandbox folders with `icacls <dir>` and remove the stale entry with `icacls <dir> /remove "Authenticated Users"` (or by SID: `icacls <dir> /remove *S-1-5-11`).
- **Across UAC (`Stage 0 → Stage 1`):** stdout/stderr redirections (`> file.txt`, pipes) do not reach the elevated child, and `--InheritEnv` inherits Stage 1's environment rather than shell-local variables set in Stage 0. Run from an already-elevated shell (or via Windows `sudo.exe --`) when piping or passing caller env vars.

## Usage

```text
Format: baresudo [Options] [--] [Command...]

Options:

  --NoLogo, -NoL
    Suppress banner message.

  --Verbose, -V
    Show detailed stage, token, integrity, environment, and working directory info.

  --WorkDir=[Path], -WD=[Path]
    Set working directory (preserves drive and UNC roots such as C:\).

  --Admin, -A
    Run as elevated Administrator (default when no downgrade flag is given).

  --Current, -C
    Use the caller's current token without triggering UAC elevation.

  --System, -S
    Run as NT AUTHORITY\SYSTEM (lsass.exe, fallback winlogon.exe).

  --TrustedInstaller, -TI
    Run as NT SERVICE\TrustedInstaller.

  --Service=[Name], -Svc=[Name]
    Run using the access token of the specified Windows service.

  --Pid=[PID]
    Run using the access token of the specified process ID.

  --Privileged, -P
    Enable all privileges on the target token.

  --Restricted, -R
    Strip privileges with CreateRestrictedToken (DISABLE_MAX_PRIVILEGE).

  --Integrity=[Level], -IL=[Level]
    Set token integrity level (Untrusted, Low, Medium, MediumPlus, High, System).

  --Profile=[Path], -Prof=[Path]
    Redirect USERPROFILE, APPDATA, LOCALAPPDATA, TEMP, TMP, HOMEDRIVE, and HOMEPATH
    to the given directory (creates AppData\Local\Temp and AppData\Roaming).

  --Sandbox=[Path]
    Shorthand for a TinyBox-style write-restricted sandbox: --Current --Restricted
    --Integrity=Low --Profile=[Path] --KillOnClose, sets __COMPAT_LAYER=RunAsInvoker,
    grants the current user SID access, and applies a Low label (NO_WRITE_UP) to
    [Path]. Reads and network remain open; use --AppContainer for read/net isolation.

  --AppContainer=[Name], -AC=[Name]
    Run inside a Windows AppContainer (blocks reading/writing user files and
    network access by default; uses an OS baseline env allowlist unless
    --InheritEnv is set; implies --Current and --KillOnClose, no UAC).

  --AllowNet, -Net
    Grant internetClient capability only to --AppContainer (no LAN/private
    network access; offline by default).

  --ShareDir=[Path], -Share=[Path]
    Grant read/execute access on [Path] to --AppContainer (repeatable; refuses
    drive, system, and profile roots).

  --CleanupAC
    Delete the AppContainer profile and revoke ACEs added during this run if
    (and only if) this run created the profile; pre-existing profiles are kept.

  --Env=[KEY=VALUE], -E=[KEY=VALUE]
    Override an environment variable (repeatable; empty value removes KEY).

  --InheritEnv, -IE
    Inherit environment block instead of creating a clean one (note: across UAC,
    inherits Stage 1's environment rather than shell-local Stage 0 variables).

  --KillOnClose, -K
    Attach child to a kill-on-close Job Object so descendants exit with BareSudo.

  --Version, -Ver
    Show version information.

  /?, -H, --Help
    Show this help message.

Notes:

  - Option names are case-insensitive; '-', '--', and '/' prefixes are accepted.
  - Both '=' and ':' are accepted for option values.
  - Use '--' to stop option parsing before a command whose arguments start with '-'.
  - By default, BareSudo builds a fresh environment block for the target token
    (no caller user variables leak). Use --InheritEnv to opt into inheritance.
  - --Current, --Restricted, --Integrity=Low|Medium|Untrusted, --Sandbox, and
    --AppContainer run without UAC when no elevated token option is requested.
  - BareSudo runs "cmd.exe" if no command is specified.
  - BareSudo propagates the full 32-bit child process exit code.
```

## Examples

Run `whoami /groups` as `TrustedInstaller` with all privileges, clean environment, and root working directory `C:\`:

```powershell
baresudo --NoLogo --TrustedInstaller --Privileged --WorkDir=C:\ -- whoami /groups
```

Run an isolated, offline **AppContainer** (cannot read `Documents`/`Desktop`/browser data, cannot write outside its package folder, cannot reach the network) and clean up the profile on exit:

```powershell
baresudo --NoLogo --AppContainer=testbox --CleanupAC -- cmd.exe
```

Run an **AppContainer** with outbound internet (`internetClient`) and read-only access to one directory:

```powershell
baresudo --NoLogo --AppContainer=netbox --AllowNet --ShareDir=C:\Tools -- cmd.exe
```

Run a TinyBox-style Low Integrity sandbox (no UAC needed, isolated profile, `NO_WRITE_UP` label, kill-on-close Job Object):

```powershell
baresudo --NoLogo --Sandbox=.\box -- cmd.exe
```

Drop privileges without touching directory ACLs:

```powershell
baresudo --NoLogo --Current --Integrity=Low --Restricted -- whoami /all
```

Run with custom environment overrides (empty value removes the variable):

```powershell
baresudo --NoLogo --System --Env=FOO=bar --Env=TEMP= --KillOnClose -- cmd.exe /c set
```

## Building from Source

```powershell
cargo build --release
```

Run formatting, lints, and unit tests:

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Credits & License

`BareSudo` is a fork and Rust rewrite of **MinSudo** and incorporates sandboxing ideas from **TinyBox**, both from [M2Team/NanaRun](https://github.com/M2Team/NanaRun).

Distributed under the [MIT License](LICENSE).
