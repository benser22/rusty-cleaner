//! Uninstaller launching for the Apps tab.
//!
//! rusty-cleaner never uninstalls anything by itself: it launches
//! the app's own uninstaller, the same command Programas y
//! características would run, with its usual visible interface. The
//! action is external and irreversible, so the GUI must confirm it
//! first. As everywhere else in the project, the system call goes
//! through a hidden PowerShell; the console hides, the uninstaller's
//! own window does not.

use std::process::Command;

use crate::domain::app::{AppSource, InstalledApp};

/// What to launch for one app.
#[derive(Debug, PartialEq, Eq)]
pub enum UninstallTarget {
    /// A classic uninstall command line.
    Command(String),
    /// A Store app: Windows' own uninstall page.
    Settings,
}

/// Picks the launch target for one inventory app.
pub fn target(app: &InstalledApp) -> Option<UninstallTarget> {
    if let Some(command) = &app.uninstall {
        return Some(UninstallTarget::Command(command.clone()));
    }
    if app.sources.contains(&AppSource::Store) {
        return Some(UninstallTarget::Settings);
    }
    None
}

/// Splits a raw uninstall command line into program and arguments,
/// following the CRT quoting rules `CommandLineToArgvW` uses:
/// outside quotes, whitespace separates; a quote toggles quoting
/// unless doubled.
pub fn split_command(command: &str) -> (String, String) {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut started = false;
    let mut chars = command.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            ' ' | '\t' if !in_quotes => {
                if started {
                    parts.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            '"' => {
                started = true;
                if chars.peek() == Some(&'"') {
                    // Doubled quote: a literal quote mark.
                    current.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            _ => {
                started = true;
                current.push(ch);
            }
        }
    }
    if started {
        parts.push(current);
    }
    if parts.is_empty() {
        return (String::new(), String::new());
    }
    let program = parts.remove(0);
    (program, parts.join(" "))
}

/// Launches the uninstaller with its own visible interface and does
/// not wait for it. Returns an error message when the launch fails.
pub fn launch(target: &UninstallTarget) -> Result<(), String> {
    let script = match target {
        UninstallTarget::Command(command) => {
            let (program, args) = split_command(command);
            if program.is_empty() {
                return Err("El desinstalador no tiene un comando válido.".into());
            }
            if args.is_empty() {
                format!("Start-Process -FilePath '{}'", ps_quote(&program))
            } else {
                format!(
                    "Start-Process -FilePath '{}' -ArgumentList '{}'",
                    ps_quote(&program),
                    ps_quote(&args)
                )
            }
        }
        // Windows opens its apps settings; the user picks the app
        // there.
        UninstallTarget::Settings => "Start-Process 'ms-settings:appsfeatures'".to_string(),
    };
    let mut command = Command::new("powershell");
    command.args(["-NoProfile", "-Command", &script]);
    crate::ports::sysproc::hidden(&mut command);
    let output = command
        .output()
        .map_err(|error| format!("No se pudo ejecutar PowerShell: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Windows no pudo lanzar el desinstalador: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Opens the default browser with a Google search for the app's
/// full name, so the user can check what a program is before
/// deciding anything about it.
pub fn open_search(name: &str) -> Result<(), String> {
    // Quoted app name plus the question the user actually has.
    let query = format!("\"{name}\" es seguro desinstalarlo");
    let url = format!("https://www.google.com/search?q={}", percent_encode(&query));
    // `start "" <url>` goes through ShellExecute, which opens the
    // default browser; the empty title eats the quoted URL. The
    // console host hides behind CREATE_NO_WINDOW.
    let mut command = Command::new("cmd");
    command.args(["/C", "start", "", &url]);
    crate::ports::sysproc::hidden(&mut command);
    command
        .spawn()
        .map_err(|error| format!("No se pudo abrir el buscador: {error}"))?;
    Ok(())
}

/// Minimal percent-encoding for a URL query value: unreserved
/// characters stay, everything else becomes %XX, spaces become +.
fn percent_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(*byte as char)
            }
            b' ' => encoded.push('+'),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

/// Opens a folder in Windows Explorer. Read-only: it is the escape
/// hatch for apps without any uninstaller.
pub fn open_folder(path: &std::path::Path) -> Result<(), String> {
    if !path.is_dir() {
        return Err("La carpeta de instalación ya no existe.".into());
    }
    Command::new("explorer")
        .arg(path)
        .spawn()
        .map_err(|error| format!("No se pudo abrir la carpeta: {error}"))?;
    Ok(())
}

/// Single-quote escaping for PowerShell string literals: every
/// embedded quote doubles.
fn ps_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quoted_programs_from_arguments() {
        let (program, args) = split_command(r#""C:\Program Files\App\unins000.exe""#);
        assert_eq!(program, r"C:\Program Files\App\unins000.exe");
        assert_eq!(args, "");

        let (program, args) = split_command("MsiExec.exe /I{1234-ABCD}");
        assert_eq!(program, "MsiExec.exe");
        assert_eq!(args, "/I{1234-ABCD}");

        let (program, args) = split_command(r#""C:\Program Files\App\un.exe" /uninstall /silent"#);
        assert_eq!(program, r"C:\Program Files\App\un.exe");
        assert_eq!(args, "/uninstall /silent");
    }

    #[test]
    fn doubled_quotes_stay_literal() {
        let command = "\"C:\\Pro\"\"gram Files\\App\\un.exe\" /x\"\"y";
        let (program, args) = split_command(command);
        assert_eq!(program, "C:\\Pro\"gram Files\\App\\un.exe");
        assert_eq!(args, "/x\"y");
    }

    #[test]
    fn empty_commands_split_to_nothing() {
        assert_eq!(split_command("   "), (String::new(), String::new()));
    }

    #[test]
    fn search_adds_the_safety_question() {
        let url = format!(
            "https://www.google.com/search?q={}",
            percent_encode("\"App 1.2\" es seguro desinstalarlo")
        );
        assert!(url.contains("%22App+1.2%22+es+seguro+desinstalarlo"));
    }

    #[test]
    fn search_queries_are_percent_encoded() {
        assert_eq!(percent_encode("App 1.2"), "App+1.2");
        assert_eq!(percent_encode("A&B/C"), "A%26B%2FC");
        assert_eq!(percent_encode("año"), "a%C3%B1o");
    }

    #[test]
    fn powershell_quotes_escape_their_own_quotes() {
        assert_eq!(ps_quote("simple"), "'simple'");
        assert_eq!(ps_quote("it's"), "'it''s'");
    }
}
