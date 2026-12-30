pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const BANNER: &str = concat!(
    "BareSudo ",
    env!("CARGO_PKG_VERSION"),
    "\nMinimal elevated launcher with a clean environment by default.\n\n"
);

pub const HELP_TEXT: &str = "\
Format: baresudo [Options] [--] [Command...]

Options:

  --NoLogo, -NoL
    Suppress banner message.

  --Verbose, -V
    Show detailed stage, token, environment, and working directory info.

  --WorkDir=[Path], -WD=[Path]
    Set working directory (preserves drive and UNC roots such as C:\\).

  --Admin, -A
    Run as elevated Administrator (default).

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
  - BareSudo runs \"cmd.exe\" if no command is specified.
  - BareSudo propagates the child process exit code.

Example:

  > baresudo --NoLogo --TrustedInstaller --Privileged --WorkDir=C:\\ whoami /groups";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    Admin,
    System,
    TrustedInstaller,
    Service(String),
    Pid(u32),
}

impl TokenSource {
    pub fn label(&self) -> String {
        match self {
            Self::Admin => "Admin".to_string(),
            Self::System => "SYSTEM".to_string(),
            Self::TrustedInstaller => "TrustedInstaller".to_string(),
            Self::Service(name) => format!("Service({name})"),
            Self::Pid(pid) => format!("PID({pid})"),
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
    pub inherit_env: bool,
    pub attach_parent: bool,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Version,
    Help { no_logo: bool },
    Run(RunOptions),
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

pub fn parse_command_line(cmdline: &str) -> Result<CliAction, CliError> {
    let Some(exe_tok) = next_token(cmdline, 0) else {
        return Ok(CliAction::Run(RunOptions {
            no_logo: false,
            verbose: false,
            work_dir: None,
            token_source: TokenSource::Admin,
            privileged: false,
            inherit_env: false,
            attach_parent: false,
            command: "cmd.exe".to_string(),
        }));
    };

    let mut pos = exe_tok.end;
    let mut no_logo = false;
    let mut verbose = false;
    let mut work_dir: Option<String> = None;
    let mut token_source: Option<TokenSource> = None;
    let mut privileged = false;
    let mut inherit_env = false;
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
            "inheritenv" | "ie" => inherit_env = true,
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
            "admin" | "administrator" | "a" => {
                set_token_source(&mut token_source, TokenSource::Admin)?;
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

    let command = if command_tail.is_empty() {
        "cmd.exe".to_string()
    } else {
        command_tail
    };

    Ok(CliAction::Run(RunOptions {
        no_logo,
        verbose,
        work_dir,
        token_source: token_source.unwrap_or(TokenSource::Admin),
        privileged,
        inherit_env,
        attach_parent,
        command,
    }))
}

fn set_token_source(slot: &mut Option<TokenSource>, next: TokenSource) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::usage(
            "Only one token source may be specified (--Admin, --System, --TrustedInstaller, --Service, or --Pid)."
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
    // Drive root like `C:\` or `C:\\\`
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let trimmed = raw.trim_end_matches('\\');
        if trimmed.len() == 2 {
            return format!("{trimmed}\\");
        }
        return trimmed.to_string();
    }

    // UNC path like `\\server\share` or `\\server\share\`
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
    if opts.inherit_env {
        parts.push("--InheritEnv".to_string());
    }
    parts.push("--".to_string());
    parts.push(opts.command.clone());
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn stage1_roundtrips_root_workdir_and_command() {
        let opts = RunOptions {
            no_logo: true,
            verbose: true,
            work_dir: Some(r"C:\".to_string()),
            token_source: TokenSource::TrustedInstaller,
            privileged: true,
            inherit_env: false,
            attach_parent: true,
            command: r#"cmd.exe /c "echo hello & ver""#.to_string(),
        };
        let serialized = format!("baresudo.exe {}", build_stage1_args(&opts, r"C:\"));
        let parsed = parse_command_line(&serialized).expect("should parse");
        assert_eq!(parsed, CliAction::Run(opts));
    }

    #[test]
    fn accepts_minsudo_prefixes_and_separators() {
        let parsed = parse_command_line(r#"baresudo.exe /TI -wd:C:\Windows\ /P whoami /all"#)
            .expect("should parse");
        assert_eq!(
            parsed,
            CliAction::Run(RunOptions {
                no_logo: false,
                verbose: false,
                work_dir: Some(r"C:\Windows".to_string()),
                token_source: TokenSource::TrustedInstaller,
                privileged: true,
                inherit_env: false,
                attach_parent: false,
                command: "whoami /all".to_string(),
            })
        );
    }

    #[test]
    fn double_dash_stops_option_parsing() {
        let parsed = parse_command_line(r#"baresudo.exe --NoLogo -- --NotAFlag /something"#)
            .expect("should parse");
        assert_eq!(
            parsed,
            CliAction::Run(RunOptions {
                no_logo: true,
                verbose: false,
                work_dir: None,
                token_source: TokenSource::Admin,
                privileged: false,
                inherit_env: false,
                attach_parent: false,
                command: "--NotAFlag /something".to_string(),
            })
        );
    }

    #[test]
    fn rejects_invalid_and_conflicting_flags() {
        assert!(parse_command_line("baresudo.exe --Bogus cmd.exe").is_err());
        assert!(parse_command_line("baresudo.exe --System --TrustedInstaller").is_err());
        assert!(parse_command_line("baresudo.exe --Admin --System").is_err());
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
            CliAction::Run(RunOptions {
                no_logo: true,
                verbose: false,
                work_dir: None,
                token_source: TokenSource::System,
                privileged: false,
                inherit_env: false,
                attach_parent: false,
                command: "cmd.exe".to_string(),
            })
        );
    }

    #[test]
    fn parses_service_with_spaces_and_colon() {
        let parsed = parse_command_line(r#"baresudo.exe --NoLogo --Service:"My Svc" whoami"#)
            .expect("should parse");
        assert_eq!(
            parsed,
            CliAction::Run(RunOptions {
                no_logo: true,
                verbose: false,
                work_dir: None,
                token_source: TokenSource::Service("My Svc".to_string()),
                privileged: false,
                inherit_env: false,
                attach_parent: false,
                command: "whoami".to_string(),
            })
        );
    }
}
