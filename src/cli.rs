pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const BANNER: &str = concat!(
    "BareSudo ",
    env!("CARGO_PKG_VERSION"),
    "\nMinimal Windows launcher with a clean environment, integrity control, and sandboxing.\n\n"
);

pub const HELP_TEXT: &str = "\
Format: baresudo [Options] [--] [Command...]

Options:

  --NoLogo, -NoL
    Suppress banner message.

  --Verbose, -V
    Show detailed stage, token, integrity, environment, and working directory info.

  --WorkDir=[Path], -WD=[Path]
    Set working directory (preserves drive and UNC roots such as C:\\).

  --Admin, -A
    Run as elevated Administrator (default when no downgrade flag is given).

  --Current, -C
    Use the caller's current token without triggering UAC elevation.

  --System, -S
    Run as NT AUTHORITY\\SYSTEM (lsass.exe, fallback winlogon.exe).

  --TrustedInstaller, -TI
    Run as NT SERVICE\\TrustedInstaller.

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
    to the given directory (creates AppData\\Local\\Temp and AppData\\Roaming).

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
  - BareSudo runs \"cmd.exe\" if no command is specified.
  - BareSudo propagates the full 32-bit child process exit code.

Examples:

  > baresudo --NoLogo --TrustedInstaller --Privileged --WorkDir=C:\\ -- whoami /groups
  > baresudo --NoLogo --AppContainer=testbox --CleanupAC -- cmd.exe
  > baresudo --NoLogo --AppContainer=netbox --AllowNet --ShareDir=C:\\Tools -- tool.exe
  > baresudo --NoLogo --Sandbox=.\\box -- cmd.exe";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    Admin,
    Current,
    System,
    TrustedInstaller,
    Service(String),
    Pid(u32),
}

impl TokenSource {
    pub fn label(&self) -> String {
        match self {
            Self::Admin => "Admin".to_string(),
            Self::Current => "Current".to_string(),
            Self::System => "SYSTEM".to_string(),
            Self::TrustedInstaller => "TrustedInstaller".to_string(),
            Self::Service(name) => format!("Service({name})"),
            Self::Pid(pid) => format!("PID({pid})"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityLevel {
    Untrusted,
    Low,
    Medium,
    MediumPlus,
    High,
    System,
}

impl IntegrityLevel {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "untrusted" => Some(Self::Untrusted),
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "mediumplus" | "medplus" => Some(Self::MediumPlus),
            "high" => Some(Self::High),
            "system" | "sys" => Some(Self::System),
            _ => None,
        }
    }

    pub fn rid(self) -> u32 {
        match self {
            Self::Untrusted => 0x0000,
            Self::Low => 0x1000,
            Self::Medium => 0x2000,
            Self::MediumPlus => 0x2100,
            Self::High => 0x3000,
            Self::System => 0x4000,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "Untrusted",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::MediumPlus => "MediumPlus",
            Self::High => "High",
            Self::System => "System",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    pub no_logo: bool,
    pub verbose: bool,
    pub work_dir: Option<String>,
    pub token_source: TokenSource,
    pub privileged: bool,
    pub restricted: bool,
    pub integrity: Option<IntegrityLevel>,
    pub profile: Option<String>,
    pub sandbox: Option<String>,
    pub app_container: Option<String>,
    pub allow_net: bool,
    pub share_dirs: Vec<String>,
    pub cleanup_ac: bool,
    pub env_overrides: Vec<(String, String)>,
    pub inherit_env: bool,
    pub kill_on_close: bool,
    pub attach_parent: bool,
    pub command: String,
}

impl RunOptions {
    /// Returns true if the requested configuration requires UAC elevation when
    /// invoked from a non-elevated process.
    pub fn needs_elevation(&self) -> bool {
        if self.app_container.is_some() {
            return false;
        }
        if self.privileged {
            return true;
        }
        if matches!(
            self.integrity,
            Some(IntegrityLevel::High | IntegrityLevel::System)
        ) {
            return true;
        }
        !matches!(self.token_source, TokenSource::Current)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Version,
    Help { no_logo: bool },
    Run(Box<RunOptions>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub message: String,
}

impl CliError {
    fn usage(msg: String) -> Self {
        Self {
            message: format!("[Error] {msg} (Use '/?', '-H', or '--Help' for usage.)"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Token {
    text: String,
    start: usize,
    end: usize,
}

/// Tokenizes a Windows command line using `CommandLineToArgvW`-compatible
/// quoting rules while recording each token's original byte range so the
/// unparsed command tail can be preserved verbatim.
fn next_token(input: &str, mut pos: usize) -> Option<Token> {
    let bytes = input.as_bytes();
    while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
        pos += 1;
    }
    if pos >= bytes.len() {
        return None;
    }

    let start = pos;
    let mut text = String::new();
    let mut in_quotes = false;
    let chars: Vec<(usize, char)> = input[pos..].char_indices().collect();
    let mut i = 0;

    while i < chars.len() {
        let (rel, ch) = chars[i];
        if ch == '\\' {
            let mut bs = 0usize;
            while i + bs < chars.len() && chars[i + bs].1 == '\\' {
                bs += 1;
            }
            if i + bs < chars.len() && chars[i + bs].1 == '"' {
                for _ in 0..(bs / 2) {
                    text.push('\\');
                }
                if bs % 2 == 1 {
                    text.push('"');
                } else if in_quotes && i + bs + 1 < chars.len() && chars[i + bs + 1].1 == '"' {
                    text.push('"');
                    i += bs + 2;
                    continue;
                } else {
                    in_quotes = !in_quotes;
                }
                i += bs + 1;
                continue;
            } else {
                for _ in 0..bs {
                    text.push('\\');
                }
                i += bs;
                continue;
            }
        } else if ch == '"' {
            if in_quotes && i + 1 < chars.len() && chars[i + 1].1 == '"' {
                text.push('"');
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
            i += 1;
            continue;
        } else if !in_quotes && (ch == ' ' || ch == '\t') {
            return Some(Token {
                text,
                start,
                end: pos + rel,
            });
        } else {
            text.push(ch);
            i += 1;
        }
    }

    Some(Token {
        text,
        start,
        end: input.len(),
    })
}

fn split_option_prefix(arg: &str) -> Option<(&str, &str)> {
    if let Some(rest) = arg.strip_prefix("--") {
        Some(("--", rest))
    } else if let Some(rest) = arg.strip_prefix('-') {
        Some(("-", rest))
    } else if let Some(rest) = arg.strip_prefix('/') {
        Some(("/", rest))
    } else {
        None
    }
}

fn split_name_value(rest: &str) -> (&str, Option<&str>) {
    let eq = rest.find('=');
    let colon = rest.find(':');
    let split_at = match (eq, colon) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    match split_at {
        Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
        None => (rest, None),
    }
}

fn is_valid_ac_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

pub fn parse_command_line(cmdline: &str) -> Result<CliAction, CliError> {
    let Some(exe_tok) = next_token(cmdline, 0) else {
        return Ok(CliAction::Run(Box::new(RunOptions {
            no_logo: false,
            verbose: false,
            work_dir: None,
            token_source: TokenSource::Admin,
            privileged: false,
            restricted: false,
            integrity: None,
            profile: None,
            sandbox: None,
            app_container: None,
            allow_net: false,
            share_dirs: Vec::new(),
            cleanup_ac: false,
            env_overrides: Vec::new(),
            inherit_env: false,
            kill_on_close: false,
            attach_parent: false,
            command: "cmd.exe".to_string(),
        })));
    };

    let mut pos = exe_tok.end;
    let mut no_logo = false;
    let mut verbose = false;
    let mut work_dir: Option<String> = None;
    let mut token_source: Option<TokenSource> = None;
    let mut privileged = false;
    let mut restricted = false;
    let mut integrity: Option<IntegrityLevel> = None;
    let mut profile: Option<String> = None;
    let mut sandbox: Option<String> = None;
    let mut app_container: Option<String> = None;
    let mut allow_net = false;
    let mut share_dirs: Vec<String> = Vec::new();
    let mut cleanup_ac = false;
    let mut env_overrides: Vec<(String, String)> = Vec::new();
    let mut inherit_env = false;
    let mut kill_on_close = false;
    let mut attach_parent = false;
    let mut show_help = false;
    let mut show_version = false;
    let mut command_tail = String::new();

    while let Some(tok) = next_token(cmdline, pos) {
        if tok.text == "--" {
            let tail = cmdline[tok.end..].trim_start_matches([' ', '\t']);
            command_tail = tail.to_string();
            break;
        }

        let Some((prefix, rest)) = split_option_prefix(&tok.text) else {
            let tail = cmdline[tok.start..].trim_start_matches([' ', '\t']);
            command_tail = tail.to_string();
            break;
        };

        if rest.is_empty() {
            let tail = cmdline[tok.start..].trim_start_matches([' ', '\t']);
            command_tail = tail.to_string();
            break;
        }

        let (name, value) = split_name_value(rest);
        let raw_flag = format!("{prefix}{name}");
        let lower = name.to_ascii_lowercase();

        match lower.as_str() {
            "nologo" | "nol" => no_logo = true,
            "verbose" | "v" => verbose = true,
            "privileged" | "p" => privileged = true,
            "restricted" | "r" => restricted = true,
            "allownet" | "net" => allow_net = true,
            "cleanupac" => cleanup_ac = true,
            "inheritenv" | "ie" => inherit_env = true,
            "killonclose" | "k" => kill_on_close = true,
            "__attachparent" => attach_parent = true,
            "help" | "h" | "?" => show_help = true,
            "version" | "ver" => show_version = true,
            "workdir" | "wd" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(CliError::usage(format!(
                        "Option {raw_flag} requires a non-empty value."
                    )));
                };
                work_dir = Some(normalize_workdir(val));
            }
            "profile" | "prof" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(CliError::usage(format!(
                        "Option {raw_flag} requires a non-empty value."
                    )));
                };
                profile = Some(normalize_workdir(val));
            }
            "sandbox" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(CliError::usage(format!(
                        "Option {raw_flag} requires a non-empty value."
                    )));
                };
                sandbox = Some(normalize_workdir(val));
            }
            "appcontainer" | "ac" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(CliError::usage(format!(
                        "Option {raw_flag} requires a non-empty profile name."
                    )));
                };
                if !is_valid_ac_name(val) {
                    return Err(CliError::usage(format!(
                        "Invalid AppContainer name '{val}'. Use 1-64 ASCII letters, digits, '.', '-', or '_'."
                    )));
                }
                app_container = Some(val.to_string());
            }
            "sharedir" | "share" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(CliError::usage(format!(
                        "Option {raw_flag} requires a non-empty path."
                    )));
                };
                share_dirs.push(normalize_workdir(val));
            }
            "integrity" | "il" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(CliError::usage(format!(
                        "Option {raw_flag} requires a level (Untrusted, Low, Medium, MediumPlus, High, System)."
                    )));
                };
                let parsed = IntegrityLevel::parse(val).ok_or_else(|| {
                    CliError::usage(format!(
                        "Invalid integrity level '{val}'. Expected one of: Untrusted, Low, Medium, MediumPlus, High, System."
                    ))
                })?;
                integrity = Some(parsed);
            }
            "env" | "e" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(CliError::usage(format!(
                        "Option {raw_flag} requires KEY=VALUE."
                    )));
                };
                let Some((k, v)) = val.split_once('=') else {
                    return Err(CliError::usage(format!(
                        "Option {raw_flag} requires KEY=VALUE."
                    )));
                };
                if !crate::env::is_valid_var_name(k) {
                    return Err(CliError::usage(format!(
                        "Invalid environment variable name '{k}'."
                    )));
                }
                env_overrides.push((k.to_string(), v.to_string()));
            }
            "admin" | "administrator" | "a" => {
                set_token_source(&mut token_source, TokenSource::Admin)?;
            }
            "current" | "c" => {
                set_token_source(&mut token_source, TokenSource::Current)?;
            }
            "system" | "s" => {
                set_token_source(&mut token_source, TokenSource::System)?;
            }
            "trustedinstaller" | "ti" => {
                set_token_source(&mut token_source, TokenSource::TrustedInstaller)?;
            }
            "service" | "svc" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(CliError::usage(format!(
                        "Option {raw_flag} requires a non-empty value."
                    )));
                };
                set_token_source(&mut token_source, TokenSource::Service(val.to_string()))?;
            }
            "pid" => {
                let pid = value
                    .and_then(|v| v.parse::<u32>().ok())
                    .filter(|&p| p > 0)
                    .ok_or_else(|| {
                        CliError::usage(format!(
                            "Option {raw_flag} requires a valid positive integer PID."
                        ))
                    })?;
                set_token_source(&mut token_source, TokenSource::Pid(pid))?;
            }
            _ => {
                return Err(CliError::usage(format!("Unknown option: {raw_flag}.")));
            }
        }

        pos = tok.end;
    }

    if show_version && command_tail.is_empty() {
        return Ok(CliAction::Version);
    }
    if show_help && command_tail.is_empty() {
        return Ok(CliAction::Help { no_logo });
    }

    if app_container.is_none() && (allow_net || !share_dirs.is_empty() || cleanup_ac) {
        return Err(CliError::usage(
            "Options --AllowNet, --ShareDir, and --CleanupAC require --AppContainer.".to_string(),
        ));
    }

    if app_container.is_some() {
        if privileged || restricted || integrity.is_some() || sandbox.is_some() {
            return Err(CliError::usage(
                "--AppContainer cannot be combined with --Privileged, --Restricted, --Integrity, or --Sandbox."
                    .to_string(),
            ));
        }
        if let Some(ts) = &token_source
            && *ts != TokenSource::Current
        {
            return Err(CliError::usage(
                "--AppContainer only supports the --Current token.".to_string(),
            ));
        }
        kill_on_close = true;
    } else if privileged && (restricted || sandbox.is_some()) {
        return Err(CliError::usage(
            "Options --Privileged and --Restricted/--Sandbox cannot be used together.".to_string(),
        ));
    }

    if sandbox.is_some() {
        restricted = true;
        kill_on_close = true;
        if integrity.is_none() {
            integrity = Some(IntegrityLevel::Low);
        }
    }

    let resolved_token = match token_source {
        Some(ts) => ts,
        None if app_container.is_some()
            || (!privileged
                && (restricted
                    || sandbox.is_some()
                    || matches!(
                        integrity,
                        Some(
                            IntegrityLevel::Untrusted
                                | IntegrityLevel::Low
                                | IntegrityLevel::Medium
                                | IntegrityLevel::MediumPlus
                        )
                    ))) =>
        {
            TokenSource::Current
        }
        None => TokenSource::Admin,
    };

    let command = if command_tail.is_empty() {
        "cmd.exe".to_string()
    } else {
        command_tail
    };

    Ok(CliAction::Run(Box::new(RunOptions {
        no_logo,
        verbose,
        work_dir,
        token_source: resolved_token,
        privileged,
        restricted,
        integrity,
        profile,
        sandbox,
        app_container,
        allow_net,
        share_dirs,
        cleanup_ac,
        env_overrides,
        inherit_env,
        kill_on_close,
        attach_parent,
        command,
    })))
}

fn set_token_source(slot: &mut Option<TokenSource>, next: TokenSource) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::usage(
            "Only one token source may be specified (--Admin, --Current, --System, --TrustedInstaller, --Service, or --Pid)."
                .to_string(),
        ));
    }
    *slot = Some(next);
    Ok(())
}

/// Normalizes a working directory path by stripping redundant trailing
/// backslashes while preserving drive roots (`C:\`), UNC roots
/// (`\\server\share\`), and lone `\`.
pub fn normalize_workdir(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }

    let bytes = raw.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let trimmed = raw.trim_end_matches('\\');
        if trimmed.len() == 2 {
            return format!("{trimmed}\\");
        }
        return trimmed.to_string();
    }

    if let Some(after_prefix) = raw.strip_prefix("\\\\") {
        let trimmed = after_prefix.trim_end_matches('\\');
        let parts: Vec<&str> = trimmed.split('\\').filter(|p| !p.is_empty()).collect();
        if parts.len() == 2 {
            return format!("\\\\{}\\{}\\", parts[0], parts[1]);
        }
        return format!("\\\\{trimmed}");
    }

    let trimmed = raw.trim_end_matches('\\');
    if trimmed.is_empty() {
        "\\".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Quotes a single value using Windows `CommandLineToArgvW` escaping rules so
/// trailing backslashes (such as `C:\`) never escape the closing quote.
pub fn quote_windows_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Serializes normalized arguments for Stage 1 re-execution.
pub fn build_stage1_args(opts: &RunOptions, work_dir: &str) -> String {
    let mut parts = Vec::new();
    parts.push("--NoLogo".to_string());
    parts.push("--__AttachParent".to_string());
    if opts.verbose {
        parts.push("--Verbose".to_string());
    }
    if !work_dir.is_empty() {
        parts.push(format!("--WorkDir={}", quote_windows_arg(work_dir)));
    }
    match &opts.token_source {
        TokenSource::Admin => parts.push("--Admin".to_string()),
        TokenSource::Current => parts.push("--Current".to_string()),
        TokenSource::System => parts.push("--System".to_string()),
        TokenSource::TrustedInstaller => parts.push("--TrustedInstaller".to_string()),
        TokenSource::Service(name) => {
            parts.push(format!("--Service={}", quote_windows_arg(name)));
        }
        TokenSource::Pid(pid) => parts.push(format!("--Pid={pid}")),
    }
    if opts.privileged {
        parts.push("--Privileged".to_string());
    }
    if opts.restricted {
        parts.push("--Restricted".to_string());
    }
    if let Some(il) = opts.integrity {
        parts.push(format!("--Integrity={}", il.as_str()));
    }
    if let Some(prof) = &opts.profile {
        parts.push(format!("--Profile={}", quote_windows_arg(prof)));
    }
    if let Some(sb) = &opts.sandbox {
        parts.push(format!("--Sandbox={}", quote_windows_arg(sb)));
    }
    for (k, v) in &opts.env_overrides {
        let pair = format!("{k}={v}");
        parts.push(format!("--Env={}", quote_windows_arg(&pair)));
    }
    if opts.inherit_env {
        parts.push("--InheritEnv".to_string());
    }
    if opts.kill_on_close {
        parts.push("--KillOnClose".to_string());
    }
    parts.push("--".to_string());
    parts.push(opts.command.clone());
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_opts() -> RunOptions {
        RunOptions {
            no_logo: false,
            verbose: false,
            work_dir: None,
            token_source: TokenSource::Admin,
            privileged: false,
            restricted: false,
            integrity: None,
            profile: None,
            sandbox: None,
            app_container: None,
            allow_net: false,
            share_dirs: Vec::new(),
            cleanup_ac: false,
            env_overrides: Vec::new(),
            inherit_env: false,
            kill_on_close: false,
            attach_parent: false,
            command: "cmd.exe".to_string(),
        }
    }

    #[test]
    fn preserves_drive_and_unc_roots() {
        assert_eq!(normalize_workdir(r"C:\"), r"C:\");
        assert_eq!(normalize_workdir(r"C:\\\"), r"C:\");
        assert_eq!(normalize_workdir(r"C:\Windows\"), r"C:\Windows");
        assert_eq!(normalize_workdir(r"C:\Windows\\"), r"C:\Windows");
        assert_eq!(normalize_workdir(r"\\server\share\"), r"\\server\share\");
        assert_eq!(
            normalize_workdir(r"\\server\share\dir\"),
            r"\\server\share\dir"
        );
        assert_eq!(normalize_workdir(""), "");
        assert_eq!(normalize_workdir(r"\"), r"\");
    }

    #[test]
    fn stage1_roundtrips_root_workdir_and_v02_flags() {
        let opts = RunOptions {
            no_logo: true,
            verbose: true,
            work_dir: Some(r"C:\".to_string()),
            token_source: TokenSource::TrustedInstaller,
            privileged: false,
            restricted: true,
            integrity: Some(IntegrityLevel::Medium),
            profile: Some(r"D:\Box".to_string()),
            env_overrides: vec![
                ("FOO".to_string(), "bar baz".to_string()),
                ("DROP".to_string(), String::new()),
            ],
            kill_on_close: true,
            attach_parent: true,
            command: r#"cmd.exe /c "echo hello & ver""#.to_string(),
            ..default_opts()
        };
        let serialized = format!("baresudo.exe {}", build_stage1_args(&opts, r"C:\"));
        let parsed = parse_command_line(&serialized).expect("should parse");
        assert_eq!(parsed, CliAction::Run(Box::new(opts)));
    }

    #[test]
    fn accepts_minsudo_prefixes_and_separators() {
        let parsed = parse_command_line(r#"baresudo.exe /TI -wd:C:\Windows\ /P whoami /all"#)
            .expect("should parse");
        assert_eq!(
            parsed,
            CliAction::Run(Box::new(RunOptions {
                work_dir: Some(r"C:\Windows".to_string()),
                token_source: TokenSource::TrustedInstaller,
                privileged: true,
                command: "whoami /all".to_string(),
                ..default_opts()
            }))
        );
    }

    #[test]
    fn double_dash_stops_option_parsing() {
        let parsed = parse_command_line(r#"baresudo.exe --NoLogo -- --NotAFlag /something"#)
            .expect("should parse");
        assert_eq!(
            parsed,
            CliAction::Run(Box::new(RunOptions {
                no_logo: true,
                command: "--NotAFlag /something".to_string(),
                ..default_opts()
            }))
        );
    }

    #[test]
    fn rejects_invalid_and_conflicting_flags() {
        assert!(parse_command_line("baresudo.exe --Bogus cmd.exe").is_err());
        assert!(parse_command_line("baresudo.exe --System --TrustedInstaller").is_err());
        assert!(parse_command_line("baresudo.exe --Admin --Current").is_err());
        assert!(parse_command_line("baresudo.exe --Privileged --Restricted").is_err());
        assert!(parse_command_line("baresudo.exe --Privileged --Sandbox=C:\\box").is_err());
        assert!(parse_command_line("baresudo.exe --Integrity=Bogus").is_err());
        assert!(parse_command_line("baresudo.exe --Env=NO_EQUALS").is_err());
        assert!(parse_command_line("baresudo.exe --Env==bad").is_err());
        assert!(parse_command_line("baresudo.exe --AllowNet cmd.exe").is_err());
        assert!(parse_command_line("baresudo.exe --ShareDir=C:\\Tools cmd.exe").is_err());
        assert!(parse_command_line("baresudo.exe --CleanupAC cmd.exe").is_err());
        assert!(parse_command_line(r#"baresudo.exe --AppContainer="bad name" cmd.exe"#).is_err());
        assert!(parse_command_line("baresudo.exe --AppContainer=bad/name cmd.exe").is_err());
        assert!(parse_command_line("baresudo.exe --AppContainer=box --System cmd.exe").is_err());
        assert!(
            parse_command_line("baresudo.exe --AppContainer=box --Privileged cmd.exe").is_err()
        );
        assert!(parse_command_line("baresudo.exe --Pid=0").is_err());
        assert!(parse_command_line("baresudo.exe --Pid=abc").is_err());
        assert!(parse_command_line("baresudo.exe --Service:").is_err());
        assert!(parse_command_line("baresudo.exe --WorkDir").is_err());
    }

    #[test]
    fn defaults_to_cmd_exe() {
        let parsed = parse_command_line("baresudo.exe --NoLogo --System").expect("should parse");
        assert_eq!(
            parsed,
            CliAction::Run(Box::new(RunOptions {
                no_logo: true,
                token_source: TokenSource::System,
                ..default_opts()
            }))
        );
    }

    #[test]
    fn parses_service_with_spaces_and_colon() {
        let parsed = parse_command_line(r#"baresudo.exe --NoLogo --Service:"My Svc" whoami"#)
            .expect("should parse");
        assert_eq!(
            parsed,
            CliAction::Run(Box::new(RunOptions {
                no_logo: true,
                token_source: TokenSource::Service("My Svc".to_string()),
                command: "whoami".to_string(),
                ..default_opts()
            }))
        );
    }

    #[test]
    fn sandbox_defaults_to_current_low_restricted_no_uac() {
        let parsed = parse_command_line(r#"baresudo.exe --NoLogo --Sandbox=C:\Temp\box cmd.exe"#)
            .expect("should parse");
        let CliAction::Run(opts) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(opts.token_source, TokenSource::Current);
        assert!(opts.restricted);
        assert!(opts.kill_on_close);
        assert_eq!(opts.integrity, Some(IntegrityLevel::Low));
        assert!(!opts.needs_elevation());
    }

    #[test]
    fn app_container_defaults_and_options() {
        let parsed = parse_command_line(
            r#"baresudo.exe --AppContainer=bs.test_1 --AllowNet --ShareDir=C:\Tools\ --CleanupAC -- whoami"#,
        )
        .expect("should parse");
        let CliAction::Run(opts) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(opts.token_source, TokenSource::Current);
        assert_eq!(opts.app_container.as_deref(), Some("bs.test_1"));
        assert!(opts.allow_net);
        assert_eq!(opts.share_dirs, vec![r"C:\Tools".to_string()]);
        assert!(opts.cleanup_ac);
        assert!(opts.kill_on_close);
        assert!(!opts.needs_elevation());
    }

    #[test]
    fn high_integrity_requires_elevation() {
        let parsed = parse_command_line("baresudo.exe --Current --Integrity=High whoami")
            .expect("should parse");
        let CliAction::Run(opts) = parsed else {
            panic!("expected Run");
        };
        assert!(opts.needs_elevation());
    }
}
