/// Make text written by someone else safe to print. Control characters and
/// text-direction overrides could redraw the screen and fake output.
pub fn safe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let reorders = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if (c.is_control() && c != '\t' && c != '\n') || reorders {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Like `safe`, for values that must stay on one line.
pub fn safe_line(text: &str) -> String {
    safe(text).replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_terminal_controls_and_keeps_ordinary_text() {
        assert_eq!(safe("résumé\t日本\nok"), "résumé\t日本\nok");
        let hostile = safe("a\u{1b}[2K\rb\u{202e}c\u{9b}");
        assert!(!hostile.contains(['\u{1b}', '\r', '\u{202e}', '\u{9b}']));
        assert_eq!(safe_line("a\nb"), "a\\nb");
    }
}
