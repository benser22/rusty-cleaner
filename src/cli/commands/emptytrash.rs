//! `rusty-cleaner empty-trash`: empties the Recycle Bin after an
//! explicit confirmation. This is the only irreversible action.

use std::io::{self, BufRead, Write};

use crate::ports::recycle;

/// Runs the flow. Returns the process exit code.
pub fn run() -> i32 {
    println!(
        "Esto vacía la Papelera de reciclaje de TODAS las unidades. No hay vuelta atrás: lo que haya ahí se pierde."
    );
    print!("¿Confirmar? [s/N] ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return 1;
    }
    let answer = line.trim().to_lowercase();
    if answer != "s" && answer != "si" && answer != "sí" {
        println!("Cancelado. No se ha vaciado nada.");
        return 0;
    }
    match recycle::empty_all() {
        Ok(()) => {
            println!("Papelera de reciclaje vaciada.");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}
