//! `rusty-cleaner whitelist add|list|remove`: whitelist management.

use crate::cli::args::WlAction;
use crate::domain::rule;
use crate::ports::env;
use crate::storage::whitelist::{self, Whitelist};

pub fn run(action: WlAction) -> i32 {
    let file = match whitelist::default_path() {
        Ok(file) => file,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    match action {
        WlAction::List => {
            let paths = whitelist::load_from(&file);
            if paths.is_empty() {
                println!("La whitelist está vacía ({}).", file.display());
            } else {
                println!("Whitelist ({}):", file.display());
                for path in &paths {
                    println!("  {path}");
                }
            }
            0
        }
        WlAction::Add { path } => {
            let expanded = expand(&path);
            let mut wl = current(&file);
            if wl.paths.iter().any(|p| p.eq_ignore_ascii_case(&expanded)) {
                println!("Ya estaba en la whitelist: {expanded}");
                return 0;
            }
            wl.paths.push(expanded.clone());
            match whitelist::save_to(&file, &wl) {
                Ok(()) => {
                    println!("Añadido a la whitelist: {expanded}");
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        WlAction::Remove { path } => {
            let expanded = expand(&path);
            let mut wl = current(&file);
            let before = wl.paths.len();
            wl.paths.retain(|p| !p.eq_ignore_ascii_case(&expanded));
            if wl.paths.len() == before {
                println!("No estaba en la whitelist: {expanded}");
                return 1;
            }
            match whitelist::save_to(&file, &wl) {
                Ok(()) => {
                    println!("Quitado de la whitelist: {expanded}");
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
    }
}

fn expand(path: &str) -> String {
    let vars = env::system_vars();
    rule::expand_path(path, &vars).display().to_string()
}

fn current(file: &std::path::Path) -> Whitelist {
    Whitelist {
        schema_version: 1,
        paths: whitelist::load_from(file),
    }
}
