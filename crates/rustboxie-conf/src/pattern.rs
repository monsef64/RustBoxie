//! Fast linear-time wildcard matcher compatible with Sandboxie's `common/pattern.c`.
//!
//! Supports:
//! - `*` matching any sequence of characters (including empty)
//! - `?` matching any single character
//! - Case-insensitive ASCII matching (Windows paths/keys/IPC names)
//! - Forward/back slash equivalence for path matching
//! - Optional negation prefix `!` is handled at policy layer

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    source: String,
    chars: Vec<char>,
    normalize_sep: bool,
}

impl Pattern {
    pub fn new(pattern: &str) -> Self {
        Self {
            source: pattern.to_string(),
            chars: pattern.chars().map(fold_ascii).collect(),
            normalize_sep: false,
        }
    }

    pub fn for_path(pattern: &str) -> Self {
        Self {
            source: pattern.to_string(),
            chars: pattern.chars().map(fold_path_char).collect(),
            normalize_sep: true,
        }
    }

    #[inline]
    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn matches(&self, text: &str) -> bool {
        let mut s: Vec<char> = if self.normalize_sep {
            text.chars().map(fold_path_char).collect()
        } else {
            text.chars().map(fold_ascii).collect()
        };
        // Exact match first, fast path.
        if wildcard_match(&self.chars, &s) {
            return true;
        }
        // Sandboxie treats a trailing backslash on directory patterns flexibly when
        // the candidate ends with the directory name without a trailing separator.
        if self.normalize_sep && self.chars.ends_with(&['\\']) && !s.ends_with(&['\\']) {
            s.push('\\');
            return wildcard_match(&self.chars, &s);
        }
        false
    }

    /// Match a path against Sandboxie's rule semantics:
    /// - Exact/wildcard match
    /// - Directory prefix match when the pattern has no trailing `*`
    pub fn matches_path_prefix(&self, path: &str) -> bool {
        let candidate: Vec<char> = path.chars().map(fold_path_char).collect();
        let trimmed_pat = trim_trailing_sep(&self.chars);
        let trimmed_cand = trim_trailing_sep(&candidate);

        if wildcard_match(trimmed_pat, trimmed_cand) {
            return true;
        }
        // If pattern ends with `\`, match anything beneath it.
        if self.chars.ends_with(&['\\']) {
            let mut pat_with_star = self.chars.clone();
            pat_with_star.push('*');
            return wildcard_match(&pat_with_star, &candidate);
        }
        // If pattern has no trailing wildcard, treat directory rule `C:\Foo` as matching `C:\Foo\...`.
        if !self.chars.ends_with(&['*']) {
            let mut pat_sub = trimmed_pat.to_vec();
            pat_sub.push('\\');
            pat_sub.push('*');
            if wildcard_match(&pat_sub, &candidate) {
                return true;
            }
        }
        false
    }
}

#[inline]
fn fold_ascii(c: char) -> char {
    c.to_ascii_lowercase()
}

#[inline]
fn fold_path_char(c: char) -> char {
    if c == '/' {
        '\\'
    } else {
        c.to_ascii_lowercase()
    }
}

#[inline]
fn trim_trailing_sep(chars: &[char]) -> &[char] {
    let mut end = chars.len();
    while end > 0 && chars[end - 1] == '\\' {
        end -= 1;
    }
    if end == 0 && !chars.is_empty() {
        &chars[..1]
    } else {
        &chars[..end]
    }
}

/// Iterative O(N*M) worst-case, O(N) typical non-recursive wildcard matcher.
fn wildcard_match(pattern: &[char], text: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[inline]
pub fn matches_glob(pattern: &str, text: &str) -> bool {
    Pattern::new(pattern).matches(text)
}

#[inline]
pub fn matches_path_rule(pattern: &str, path: &str) -> bool {
    Pattern::for_path(pattern).matches_path_prefix(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_wildcards() {
        assert!(matches_glob("*.exe", "notepad.EXE"));
        assert!(matches_glob("fire*", "Firefox.exe"));
        assert!(matches_glob("a?c", "abC"));
        assert!(!matches_glob("a?c", "ac"));
        assert!(!matches_glob("*.dll", "notepad.exe"));
    }

    #[test]
    fn path_prefix_and_slash_normalization() {
        assert!(matches_path_rule(r"C:\Users\Alice\Documents", r"c:/users/alice/documents/report.pdf"));
        assert!(matches_path_rule(r"C:\Users\Alice\Documents\", r"C:\Users\Alice\Documents\sub\a.txt"));
        assert!(matches_path_rule(r"C:\Temp\*", r"C:\Temp\file.tmp"));
        assert!(!matches_path_rule(r"C:\Users\Alice\Doc", r"C:\Users\Alice\Documents\a.txt"));
        assert!(matches_path_rule(r"*\BaseNamedObjects*\Example_*", r"\Sessions\1\BaseNamedObjects\Example_Lock"));
    }

    #[test]
    fn pathological_star_pattern_finishes_fast() {
        let pat = "*a*a*a*a*a*b";
        let text = "a".repeat(200);
        assert!(!matches_glob(pat, &text));
    }
}
