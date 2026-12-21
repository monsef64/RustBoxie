//! Sandboxie-compatible copy-on-write path translator (`drive\<letter>\...`).
//!
//! Maps host Windows paths into the sandbox root:
//! - `C:\Windows\foo.txt` -> `<box_root>\drive\C\Windows\foo.txt`
//! - `\\?\D:\Data\a.bin`  -> `<box_root>\drive\D\Data\a.bin`
//! - Paths already inside `<box_root>` are returned unchanged.

/// Translate a host path into its sandboxed copy-on-write destination.
/// Returns `None` for device pipes (`\\.\...`, `\Device\...`) or paths already inside `box_root`.
pub fn translate_to_sandbox(box_root: &str, path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let clean_root = box_root.trim_end_matches(['\\', '/']);
    let norm = path.replace('/', "\\");
    let low_norm = norm.to_ascii_lowercase();
    let low_root = clean_root.to_ascii_lowercase();

    // Already inside the sandbox.
    if low_norm.starts_with(&low_root)
        && (low_norm.len() == low_root.len()
            || low_norm.as_bytes().get(low_root.len()) == Some(&b'\\'))
    {
        return None;
    }

    // Do not redirect Win32 device namespace paths (`\\.\pipe\...`, `\Device\...`).
    if norm.starts_with(r"\\.\") || low_norm.starts_with(r"\device\") {
        return None;
    }

    // Strip extended-length prefix `\\?\` or kernel prefix `\??\`.
    let stripped = norm
        .strip_prefix(r"\\?\")
        .or_else(|| norm.strip_prefix(r"\??\"))
        .unwrap_or(&norm);

    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let rest = stripped[2..].trim_start_matches('\\');
        if rest.is_empty() {
            return Some(format!(r"{clean_root}\drive\{drive}"));
        }
        return Some(format!(r"{clean_root}\drive\{drive}\{rest}"));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_drive_paths_and_skips_already_boxed() {
        let root = r"C:\RustBoxie\alice\DefaultBox";
        assert_eq!(
            translate_to_sandbox(root, r"C:\Users\alice\test.txt").as_deref(),
            Some(r"C:\RustBoxie\alice\DefaultBox\drive\C\Users\alice\test.txt")
        );
        assert_eq!(
            translate_to_sandbox(root, r"\\?\d:/data/app.db").as_deref(),
            Some(r"C:\RustBoxie\alice\DefaultBox\drive\D\data\app.db")
        );
        assert_eq!(
            translate_to_sandbox(root, r"c:\rustboxie\alice\defaultbox\drive\C\a.txt"),
            None
        );
        assert_eq!(translate_to_sandbox(root, r"\\.\pipe\foo"), None);
    }
}
