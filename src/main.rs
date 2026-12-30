mod cli;
mod exec;
mod token;
mod win32;

use std::process::ExitCode;

use cli::{BANNER, CliAction, HELP_TEXT, VERSION, parse_command_line};

fn main() -> ExitCode {
    let cmdline = win32::get_command_line();
    let action = match parse_command_line(&cmdline) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("{}", err.message);
            return ExitCode::from(2);
        }
    };

    match action {
        CliAction::Version => {
            println!("BareSudo {VERSION}");
            ExitCode::SUCCESS
        }
        CliAction::Help { no_logo } => {
            if !no_logo {
                print!("{BANNER}");
            }
            println!("{HELP_TEXT}");
            ExitCode::SUCCESS
        }
        CliAction::Run(opts) => {
            if !opts.no_logo {
                print!("{BANNER}");
            }
            match exec::execute(&opts) {
                Ok(code) => ExitCode::from((code & 0xFF) as u8),
                Err(err) => {
                    eprintln!("[Error] {err}");
                    ExitCode::from(1)
                }
            }
        }
    }
}
