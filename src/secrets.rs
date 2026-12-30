//! Heuristic detection of likely secrets. Staging still proceeds: the warning
//! is there so a person can unstage before committing.

const SCAN_LIMIT: usize = 2 * 1024 * 1024;

const MARKERS: &[&str] = &[
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN DSA PRIVATE KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AKIA",
    "ghp_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
];

/// Return a short reason if `bytes` looks like it holds a secret.
pub fn looks_like_secret(path: &str, bytes: &[u8]) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.eq_ignore_ascii_case("id_rsa")
        || name.eq_ignore_ascii_case("id_ed25519")
        || name.eq_ignore_ascii_case("identity.key")
        || name.ends_with(".pem")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
    {
        return Some("the file name looks like a private key");
    }
    let sample = if bytes.len() > SCAN_LIMIT {
        &bytes[..SCAN_LIMIT]
    } else {
        bytes
    };
    let Ok(text) = std::str::from_utf8(sample) else {
        return None;
    };
    for marker in MARKERS {
        if text.contains(marker) {
            return Some("the contents look like a private key or access token");
        }
    }
    None
}

pub fn warn_if_secret(path: &str, bytes: &[u8]) {
    if let Some(reason) = looks_like_secret(path, bytes) {
        eprintln!(
            "Warning: {:?} may contain a secret ({reason}). It was staged; unstage it before committing if that is wrong.",
            path
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn private_keys_and_tokens_are_flagged() {
        assert!(looks_like_secret("id_rsa", b"anything").is_some());
        assert!(looks_like_secret("notes.txt", b"-----BEGIN OPENSSH PRIVATE KEY-----\n").is_some());
        assert!(looks_like_secret("cfg.env", b"token=ghp_abcdefghijklmnopqrstuv").is_some());
        assert!(looks_like_secret("readme.txt", b"hello world").is_none());
    }
}
