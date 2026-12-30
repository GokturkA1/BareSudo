# BareSudo

A minimal elevated Windows launcher written in Rust — a fork and complete Rust rewrite of [MinSudo](https://github.com/M2Team/NanaRun) with a **bare (non-inherited) environment block by default** and extensible token sources.

Like `MinSudo`, `BareSudo` lets you run elevated console apps inline inside a non-elevated console/Windows Terminal tab using standard UAC elevation (`ShellExecuteExW("runas")`) — with no credential cache, no custom Windows service, and no RPC/IPC daemon.

## System Requirements

- Supported OS: Windows 10 / 11 (Windows Vista+ APIs)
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

## What's New & Fixed vs. MinSudo

| Feature / Behavior | `MinSudo` (`NanaRun`) | `BareSudo` |
|---|---|---|
| Implementation | C++ (`Mile.Helpers`) | Rust (`windows-sys`, ~168 KB release) |
| Default environment | Inherits caller (`CurrentToken, TRUE`) — leaks `USERPROFILE` & user vars | **Clean/bare** (`TargetToken, FALSE`) — e.g. `systemprofile` for `SYSTEM`/`TrustedInstaller` |
| Inherit caller env | Always on | Opt-in via `--InheritEnv` / `-IE` |
| Root `WorkDir` (`C:\`) | Strips trailing `\` unconditionally (`C:\` → `C:`) | Preserves drive (`C:\`) & UNC (`\\server\share\`) roots |
| Console attachment | Unconditional `FreeConsole()` + unchecked `AttachConsole()` | Uses `--__AttachParent` + `FreeConsole()`/`AttachConsole()` + `CONIN$`/`CONOUT$` rebind for Stage 0 → 1; preserves pipes on direct Stage 1 |
| Exit code propagation | Always returns `0` | Propagates child exit code (`2` on CLI error, `1` on runtime error) |
| Token sources | Admin, `SYSTEM`, `TrustedInstaller` | Admin, `SYSTEM`, `TrustedInstaller`, **`--Service=[Name]`**, **`--Pid=[PID]`** |
| Option validation | Silently ignores unknown flags when combined with other args/command | Rejects unknown flags and conflicting token sources; supports `--` terminator |

## Usage

```text
Format: baresudo [Options] [--] [Command...]

Options:

  --NoLogo, -NoL
    Suppress banner message.

  --Verbose, -V
    Show detailed stage, token, environment, and working directory info.

  --WorkDir=[Path], -WD=[Path]
    Set working directory (preserves drive and UNC roots such as C:\).

  --Admin, -A
    Run as elevated Administrator (default).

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

  --InheritEnv, -IE
    Inherit the caller's environment block instead of creating a clean one.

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
  - BareSudo runs "cmd.exe" if no command is specified.
  - BareSudo propagates the child process exit code.
```

## Examples

Run `whoami /groups` as `TrustedInstaller` with all privileges, clean environment, and root working directory `C:\`:

```powershell
baresudo --NoLogo --TrustedInstaller --Privileged --WorkDir=C:\ -- whoami /groups
```

Run a command as `SYSTEM` while opting into the caller's environment block:

```powershell
baresudo --NoLogo --System --InheritEnv -- cmd.exe /c set
```

Run using another service's or process's access token:

```powershell
baresudo --NoLogo --Service=TrustedInstaller -- whoami /groups
baresudo --NoLogo --Pid=1234 -- whoami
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

`BareSudo` is a fork and Rust rewrite of **MinSudo** from [M2Team/NanaRun](https://github.com/M2Team/NanaRun).

Distributed under the [MIT License](LICENSE).
