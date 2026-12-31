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
| Write isolation | — | `DISABLE_MAX_PRIVILEGE` + `Low` + folder `Low` SACL | **`--Restricted`**, **`--Integrity=[Level]`**, **`--Sandbox=[Path]`** (refuses drive/system roots) |
| **Read + network isolation** | — | — | **`--AppContainer=[Name]`** (blocks user file reads/writes & network by default; opt-in **`--AllowNet`**, read-only **`--ShareDir=[Path]`**, **`--CleanupAC`**) |
| Custom command in sandbox | — | `cmd.exe` only (`Startup.cmd`) | Any command (defaults to `cmd.exe`) |
| Kill-on-close Job Object | — | Always on (`PROC_THREAD_ATTRIBUTE_JOB_LIST`) | Opt-in **`--KillOnClose`** (`-K`), enabled by `--Sandbox` & `--AppContainer` |
| Root `WorkDir` (`C:\`) | Strips trailing `\` (`C:\` → `C:`) | Strips trailing `\` | Preserves drive (`C:\`) & UNC (`\\server\share\`) roots |
| Console attachment | Unconditional `FreeConsole()` | Runs directly (no elevation) | `--__AttachParent` + `CONIN$`/`CONOUT$` rebind for Stage 0 → 1; preserves pipes on direct Stage 1 |
| Exit code propagation | Always returns `0` | Propagates exit code | Propagates **full 32-bit** child exit code (e.g. `0xC0000142`), `2` on CLI error, `1` on runtime error |
| Option validation | Silently ignores unknown flags with other args | Single positional `[ProfileRoot]` | Rejects unknown/conflicting flags; supports `--` terminator |

## Security Note

`BareSudo` does **not** bypass UAC or escalate unprivileged accounts. `SYSTEM`, `TrustedInstaller`, `--Service`, and `--Pid` modes require an already-elevated Administrator token (or explicit UAC consent). `--AppContainer` and `--Sandbox` help isolate untrusted CLI binaries you intentionally launch inside them, though they are not a replacement for a full VM / Windows Sandbox against kernel or sandbox-escape exploits.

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
    Shorthand for a TinyBox-style sandbox: --Current --Restricted --Integrity=Low
    --Profile=[Path] --KillOnClose, sets __COMPAT_LAYER=RunAsInvoker, and applies
    a Low mandatory label (NO_WRITE_UP) to [Path].

  --AppContainer=[Name], -AC=[Name]
    Run inside a Windows AppContainer (blocks reading/writing user files and
    network access by default; implies --Current and --KillOnClose, no UAC).

  --AllowNet, -Net
    Grant internetClient capability to --AppContainer (offline by default).

  --ShareDir=[Path], -Share=[Path]
    Grant read/execute access on [Path] to --AppContainer (repeatable; refuses
    drive and system roots).

  --CleanupAC
    Delete the AppContainer profile after the child process exits.

  --Env=[KEY=VALUE], -E=[KEY=VALUE]
    Override an environment variable (repeatable; empty value removes KEY).

  --InheritEnv, -IE
    Inherit the caller's environment block instead of creating a clean one.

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
