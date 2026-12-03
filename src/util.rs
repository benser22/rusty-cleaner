/// Formatting and argument parsing utilities.
pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

/// Parses a size like "500MB", "1KB", "1024". Base 1024.
pub fn parse_size(text: &str) -> Result<u64, String> {
    let trimmed = text.trim().to_uppercase();
    let (number, factor) = if let Some(rest) = trimmed.strip_suffix("KB") {
        (rest, 1024u64)
    } else if let Some(rest) = trimmed.strip_suffix("MB") {
        (rest, 1024 * 1024)
    } else if let Some(rest) = trimmed.strip_suffix("GB") {
        (rest, 1024 * 1024 * 1024)
    } else if let Some(rest) = trimmed.strip_suffix('B') {
        (rest, 1)
    } else {
        (trimmed.as_str(), 1)
    };

    number
        .trim()
        .parse::<u64>()
        .map(|n| n * factor)
        .map_err(|_| format!("tamaño no válido: '{text}' (ej. 500MB, 1KB, 4096)"))
}

/// Parses an age like "180d" (days), "2w" (weeks) or "1y" (years).
pub fn parse_age(text: &str) -> Result<std::time::Duration, String> {
    let trimmed = text.trim().to_lowercase();
    let days = if let Some(rest) = trimmed.strip_suffix('d') {
        rest
    } else if let Some(rest) = trimmed.strip_suffix('w') {
        rest
    } else if let Some(rest) = trimmed.strip_suffix('y') {
        rest
    } else {
        return Err(format!("antigüedad no válida: '{text}' (ej. 180d, 2w, 1y)"));
    };

    let unit = if trimmed.ends_with('d') {
        1u64
    } else if trimmed.ends_with('w') {
        7
    } else {
        365
    };

    days.trim()
        .parse::<u64>()
        .map(|n| std::time::Duration::from_secs(n * unit * 24 * 60 * 60))
        .map_err(|_| format!("antigüedad no válida: '{text}'"))
}

/// Escapes text for embedding into HTML.
pub fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("500MB").unwrap(), 500 * 1024 * 1024);
        assert_eq!(parse_size("1KB").unwrap(), 1024);
        assert_eq!(parse_size("4096").unwrap(), 4096);
        assert_eq!(parse_size("2 GB").unwrap(), 2 * 1024 * 1024 * 1024);
        assert!(parse_size("12qb").is_err());
        assert!(parse_size("MB").is_err());
    }

    #[test]
    fn parses_ages() {
        assert_eq!(
            parse_age("180d").unwrap(),
            std::time::Duration::from_secs(180 * 86400)
        );
        assert_eq!(
            parse_age("2w").unwrap(),
            std::time::Duration::from_secs(14 * 86400)
        );
        assert_eq!(
            parse_age("1y").unwrap(),
            std::time::Duration::from_secs(365 * 86400)
        );
        assert!(parse_age("180").is_err());
        assert!(parse_age("3m").is_err());
    }

    #[test]
    fn human_formats() {
        assert_eq!(human(5), "5 B");
        assert_eq!(human(2048), "2.0 KB");
        assert_eq!(human(1503238553), "1.4 GB");
    }

    #[test]
    fn escapes_html() {
        assert_eq!(
            escape_html(r#"<a href="x">&'!"#),
            "&lt;a href=&quot;x&quot;&gt;&amp;'!"
        );
    }
}
