//! Binary entry point: only parses arguments and dispatches.
//! All logic lives in the `rusty_cleaner` library.

use clap::Parser as _;

use rusty_cleaner::cli::args::{Cli, Command};
use rusty_cleaner::cli::commands;
use rusty_cleaner::gui;

fn main() {
    let cli = Cli::parse();
    match cli.command {
        // No subcommand: open the GUI (also on double-click of the exe)
        None => {
            if let Err(e) = gui::run() {
                eprintln!("error al abrir la interfaz: {e}");
                std::process::exit(1);
            }
        }
        Some(Command::Whitelist { action }) => {
            std::process::exit(commands::whitelist::run(action));
        }
        Some(Command::Clean { from, log }) => {
            std::process::exit(commands::clean::run(&from, log));
        }
        Some(Command::Scan {
            app,
            format,
            output,
            excludes,
            deep,
        }) => {
            if deep {
                commands::scan::run_deep(app, format, output, excludes);
            } else {
                commands::scan::run(app, format, output, excludes);
            }
        }
        Some(Command::Find {
            path,
            older_than,
            min_size,
            format,
            output,
            excludes,
        }) => commands::find::run(path, older_than, min_size, format, output, excludes),
    }
}
