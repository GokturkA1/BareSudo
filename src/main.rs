mod cli;
mod env;
mod exec;
mod sandbox;
mod token;
mod win32;

use std::process;

use cli::{BANNER, CliAction, HELP_TEXT, VERSION, parse_command_line};

fn main() {
    let cmdline = win32::get_command_line();
    let action = match parse_command_line(&cmdline) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("{}", err.message);
            process::exit(2);
        }
    };

    match action {
        CliAction::Version => {
            println!("BareSudo {VERSION}");
        }
        CliAction::Help { no_logo } => {
            if !no_logo {
                print!("{BANNER}");
            }
            println!("{HELP_TEXT}");
        }
        CliAction::Run(opts) => {
            if !opts.no_logo {
                print!("{BANNER}");
            }
            match exec::execute(&opts) {
                Ok(code) => process::exit(code),
                Err(err) => {
                    eprintln!("[Error] {err}");
                    process::exit(1);
                }
            }
        }
    }
}
