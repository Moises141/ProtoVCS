//! Output for tools and AI agents. Much of what gets printed was written by
//! other people, so it is kept inside JSON strings or Markdown code.

use crate::display::{safe, safe_line};
use anyhow::Result;
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Text,
    Json,
    Markdown,
}

/// One line of JSON. Characters that could disturb a terminal are written as
/// `\u` escapes, which leaves the decoded value unchanged.
pub fn json(value: &impl Serialize) -> Result<()> {
    let mut out = String::new();
    for c in serde_json::to_string(value)?.chars() {
        if matches!(c, '\u{7f}'..='\u{9f}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    println!("{out}");
    Ok(())
}

/// A run of backticks longer than any inside `text`.
fn fence_for(text: &str, shortest: usize) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    "`".repeat(shortest.max(longest + 1))
}

/// Inline code that the text cannot break out of.
pub fn code(text: &str) -> String {
    let text = safe_line(text);
    if text.is_empty() {
        return "(none)".to_string();
    }
    let fence = fence_for(&text, 1);
    let pad = if text.starts_with('`') || text.ends_with('`') { " " } else { "" };
    format!("{fence}{pad}{text}{pad}{fence}")
}

/// A fenced block that the text cannot break out of.
pub fn block(language: &str, text: &str) -> String {
    let text = safe(text);
    let fence = fence_for(&text, 3);
    let end = if text.ends_with('\n') { "" } else { "\n" };
    format!("{fence}{language}\n{text}{end}{fence}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_text_cannot_leave_its_code_span() {
        assert_eq!(code("a`b"), "``a`b``");
        assert_eq!(code("`x`"), "`` `x` ``");
        assert_eq!(code("a\n# fake"), "`a\\n# fake`");
        let fenced = block("diff", "```\n# fake heading\n````");
        assert!(fenced.starts_with("`````diff\n") && fenced.ends_with("\n`````\n"));
    }
}
