//! Binary entry point: only parses arguments and dispatches.
//! All logic lives in the `rusty_cleaner` library.
//!
//! GUI subsystem: double-clicking the exe opens no console window (Windows
//! Terminal also ignores `ShowWindow(SW_HIDE)` on consoles, so hiding was
//! not an option). The CLI regains its output through `reattach_console`.

// GUI subsystem: no console is allocated for this process on launch.
#![windows_subsystem = "windows"]

use clap::Parser as _;

use rusty_cleaner::cli::args::{Cli, Command, Format};
use rusty_cleaner::cli::commands;
use rusty_cleaner::gui;

fn main() {
    reattach_console();
    let cli = Cli::parse();
    match cli.command {
        // No subcommand: open the GUI (also on double-click of the exe)
        None => {
            if let Err(e) = gui::run(cli.admin) {
                eprintln!("error al abrir la interfaz: {e}");
                std::process::exit(1);
            }
        }
        Some(Command::Resources { action }) => match action {
            rusty_cleaner::cli::args::ResourcesAction::Status {
                interval,
                samples,
                json,
            } => {
                std::process::exit(commands::resources::run_status(
                    &commands::resources::StatusOptions {
                        interval,
                        samples,
                        json,
                    },
                ));
            }
            rusty_cleaner::cli::args::ResourcesAction::Advise { json } => {
                std::process::exit(commands::resources::run_advise(
                    &commands::resources::AdviseOptions { json },
                ));
            }
            rusty_cleaner::cli::args::ResourcesAction::Stop { target, yes, json } => {
                std::process::exit(commands::resources::run_stop(
                    &commands::resources::StopOptions { target, yes, json },
                ));
            }
            rusty_cleaner::cli::args::ResourcesAction::Efficiency {
                pid,
                priority_only,
                restore,
                yes,
                json,
            } => {
                std::process::exit(commands::resources::run_efficiency(
                    &commands::resources::EfficiencyOptions {
                        pid,
                        priority_only,
                        restore,
                        yes,
                        json,
                    },
                ));
            }
            rusty_cleaner::cli::args::ResourcesAction::PowerPlan {
                guid,
                list,
                restore,
                yes,
                json,
            } => {
                std::process::exit(commands::resources::run_power_plan(
                    &commands::resources::PowerPlanOptions {
                        guid,
                        list,
                        restore,
                        yes,
                        json,
                    },
                ));
            }
            rusty_cleaner::cli::args::ResourcesAction::Close { pid, yes, json } => {
                std::process::exit(commands::resources::run_close(
                    &commands::resources::CloseOptions { pid, yes, json },
                ));
            }
            rusty_cleaner::cli::args::ResourcesAction::ForceClose { pid, yes, json } => {
                std::process::exit(commands::resources::run_force_close(
                    &commands::resources::CloseOptions { pid, yes, json },
                ));
            }
            rusty_cleaner::cli::args::ResourcesAction::History { limit, json } => {
                std::process::exit(commands::resources::run_history(
                    &commands::resources::HistoryOptions { limit, json },
                ));
            }
            rusty_cleaner::cli::args::ResourcesAction::Session { action } => match action {
                rusty_cleaner::cli::args::SessionAction::Preview {
                    preset,
                    minutes,
                    json,
                } => {
                    std::process::exit(commands::resources::run_session_preview(
                        &commands::resources::SessionPreviewOptions {
                            preset,
                            minutes,
                            json,
                        },
                    ));
                }
                rusty_cleaner::cli::args::SessionAction::List { json } => {
                    std::process::exit(commands::resources::run_session_list(
                        &commands::resources::SessionListOptions { json },
                    ));
                }
                rusty_cleaner::cli::args::SessionAction::Restore { id, yes, json } => {
                    std::process::exit(commands::resources::run_session_restore(
                        &commands::resources::SessionRestoreOptions { id, yes, json },
                    ));
                }
            },
            rusty_cleaner::cli::args::ResourcesAction::Processes { sort, limit, json } => {
                std::process::exit(commands::resources::run_processes(
                    &commands::resources::ProcessesOptions {
                        sort: sort.sort(),
                        limit,
                        json,
                    },
                ));
            }
        },
        Some(Command::Whitelist { action }) => {
            std::process::exit(commands::whitelist::run(action));
        }
        Some(Command::Apps {
            format,
            output,
            running,
        }) => {
            std::process::exit(commands::apps::run(commands::apps::Options {
                format,
                output,
                running,
            }));
        }
        Some(Command::Clean { from, log }) => {
            std::process::exit(commands::clean::run(&from, log));
        }
        Some(Command::Disable { from }) => {
            std::process::exit(commands::disable::run(&from));
        }
        Some(Command::Restore) => {
            std::process::exit(commands::disable::run_restore());
        }
        Some(Command::RestoreClean) => {
            std::process::exit(commands::restoreclean::run());
        }
        Some(Command::EmptyTrash) => {
            std::process::exit(commands::emptytrash::run());
        }
        Some(Command::Scan {
            app,
            category,
            format,
            output,
            excludes,
            deep,
            recommendation,
            explain,
        }) => {
            commands::scan::run(commands::scan::Options {
                app,
                categories: category,
                format,
                output,
                excludes,
                deep_alias: deep,
                recommendation,
                explain,
            });
        }
        Some(Command::Explain {
            app,
            category,
            deep,
        }) => {
            commands::scan::run(commands::scan::Options {
                app,
                categories: category,
                format: Format::Table,
                output: None,
                excludes: Vec::new(),
                deep_alias: deep,
                recommendation: None,
                explain: true,
            });
        }
    }
}

/// Wire stdin/stdout/stderr up to the terminal that launched this
/// GUI-subsystem executable, so `rusty-cleaner scan ...` prints normally.
/// No-op when double-clicked (no parent console to attach to) or when the
/// output is already connected (redirected to a file or pipe), preserving
/// `rusty-cleaner scan > salida.txt`.
#[cfg(windows)]
#[allow(unsafe_code)]
fn reattach_console() {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt as _;

    // Only CLI invocations carry arguments; a bare double-click launch must
    // not attach, because a process attached to a console is killed when
    // that console window closes (CTRL_CLOSE_EVENT).
    if std::env::args_os().count() <= 1 {
        return;
    }

    extern "system" {
        fn AttachConsole(process_id: u32) -> i32;
        fn GetStdHandle(handle_id: u32) -> isize;
        fn SetStdHandle(handle_id: u32, handle: isize) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut core::ffi::c_void,
            disposition: u32,
            flags: u32,
            template: isize,
        ) -> isize;
    }

    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: isize = -1;

    // CONIN$ and CONOUT$ name the active console device.
    let wide = |text: &str| -> Vec<u16> { OsStr::new(text).encode_wide().chain(Some(0)).collect() };

    unsafe {
        // Already connected: don't touch the handles.
        let existing = GetStdHandle(STD_OUTPUT_HANDLE);
        if existing != 0 && existing != INVALID_HANDLE_VALUE {
            return;
        }
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return; // double-clicked: no parent console
        }
        let conout = CreateFileW(
            wide("CONOUT$").as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            0,
        );
        SetStdHandle(STD_OUTPUT_HANDLE, conout);
        SetStdHandle(STD_ERROR_HANDLE, conout);
        let conin = CreateFileW(
            wide("CONIN$").as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            0,
        );
        SetStdHandle(STD_INPUT_HANDLE, conin);
    }
}

#[cfg(not(windows))]
fn reattach_console() {}
