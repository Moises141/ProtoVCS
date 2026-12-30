//! Path exclusion from `.protoignore` and `.gitignore`.
//!
//! This is a practical subset of Git's rules: comments, blank lines, negation
//! with `!`, directory-only patterns ending in `/`, anchored patterns with a
//! leading `/`, and `*`, `**` and `?` wildcards. The last matching rule wins.

use anyhow::Result;
use std::fs;
use std::path::Path;

struct Rule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    pattern: String,
}

pub struct Ignore {
    rules: Vec<Rule>,
}

impl Ignore {
    pub fn empty() -> Self {
        Self { rules: Vec::new() }
    }

    pub fn load(root: &Path) -> Result<Self> {
        let mut rules = Vec::new();
        for name in [".gitignore", ".protoignore"] {
            let path = root.join(name);
            if path.is_file() {
                rules.extend(parse_file(&fs::read_to_string(path)?));
            }
        }
        Ok(Self { rules })
    }

    /// `rel` is a repository-relative path with `/` separators.
    pub fn ignored(&self, rel: &str, is_dir: bool) -> bool {
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return false;
        }
        let mut ignored = false;
        for rule in &self.rules {
            if matches_rule(rule, rel, is_dir) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn parse_file(text: &str) -> Vec<Rule> {
    let mut rules = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut negated = false;
        let mut pattern = line;
        if let Some(rest) = pattern.strip_prefix('!') {
            negated = true;
            pattern = rest;
        }
        let dir_only = pattern.ends_with('/');
        if dir_only {
            pattern = pattern.trim_end_matches('/');
        }
        let anchored = pattern.starts_with('/') || pattern.contains('/');
        let pattern = pattern.trim_start_matches('/').to_string();
        if pattern.is_empty() {
            continue;
        }
        rules.push(Rule {
            negated,
            dir_only,
            anchored,
            pattern,
        });
    }
    rules
}

fn matches_rule(rule: &Rule, rel: &str, is_dir: bool) -> bool {
    if rule.dir_only && !is_dir {
        // Ignore files that sit under a matching directory.
        let mut prefix = String::new();
        for part in rel.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if prefix != rel && glob_match_path(rule, &prefix, true) {
                return true;
            }
        }
        return false;
    }
    glob_match_path(rule, rel, is_dir)
}

fn glob_match_path(rule: &Rule, rel: &str, _is_dir: bool) -> bool {
    if rule.anchored {
        return glob_match(&rule.pattern, rel);
    }
    if glob_match(&rule.pattern, rel) {
        return true;
    }
    rel.split('/').any(|part| glob_match(&rule.pattern, part))
        || rel
            .match_indices('/')
            .any(|(i, _)| glob_match(&rule.pattern, &rel[i + 1..]))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_bytes(pattern.as_bytes(), text.as_bytes())
}

fn glob_match_bytes(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.first() {
        None => text.is_empty(),
        Some(b'*') if pattern.get(1) == Some(&b'*') => {
            let rest = if pattern.get(2) == Some(&b'/') {
                &pattern[3..]
            } else {
                &pattern[2..]
            };
            if glob_match_bytes(rest, text) {
                return true;
            }
            for i in 0..=text.len() {
                if glob_match_bytes(rest, &text[i..]) {
                    return true;
                }
                if i < text.len() && text[i] == b'/' && glob_match_bytes(pattern, &text[i + 1..]) {
                    return true;
                }
            }
            false
        }
        Some(b'*') => {
            if glob_match_bytes(&pattern[1..], text) {
                return true;
            }
            for i in 0..text.len() {
                if text[i] == b'/' {
                    break;
                }
                if glob_match_bytes(&pattern[1..], &text[i + 1..]) {
                    return true;
                }
            }
            false
        }
        Some(b'?') => {
            !text.is_empty() && text[0] != b'/' && glob_match_bytes(&pattern[1..], &text[1..])
        }
        Some(&c) => !text.is_empty() && text[0] == c && glob_match_bytes(&pattern[1..], &text[1..]),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn ignore(text: &str) -> Ignore {
        Ignore {
            rules: parse_file(text),
        }
    }

    #[test]
    fn gitignore_subset_matches_common_rules() {
        let rules = ignore("target/\n*.o\n!keep.o\n/build\nfoo/**/bar\n");
        assert!(rules.ignored("target", true));
        assert!(rules.ignored("target/debug/proto", false));
        assert!(rules.ignored("src/a.o", false));
        assert!(!rules.ignored("keep.o", false));
        assert!(rules.ignored("build", true));
        assert!(rules.ignored("foo/x/bar", false));
        assert!(!rules.ignored("src/main.rs", false));
    }
}
