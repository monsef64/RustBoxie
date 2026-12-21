//! Quick file recovery scanner and safe exporter out of a sandbox `FileRoot`.
//!
//! Security guarantees:
//! - Rejects symlink escapes and `..` path traversal components
//! - Respects `AutoRecoverIgnore` patterns from `BoxPolicy`
//! - Never overwrites host files unless `overwrite = true`

use std::fs;
use std::path::{Component, Path, PathBuf};

use rustboxie_conf::BoxPolicy;

use crate::error::{Error, Result};

#[derive(Clone, Debug)]
pub struct RecoveryEntry {
    pub relative_path: PathBuf,
    pub sandbox_path: PathBuf,
    pub size_bytes: u64,
    pub ignored: bool,
}

#[derive(Clone, Debug, Default)]
pub struct RecoveryReport {
    pub entries: Vec<RecoveryEntry>,
    pub recovered: usize,
    pub skipped: usize,
}

/// Scan files staged inside `<box_root>/user/current` or `<box_root>/drive/...`.
pub fn scan_recoverable(box_root: &Path, policy: Option<&BoxPolicy>) -> Result<Vec<RecoveryEntry>> {
    let mut out = Vec::new();
    if !box_root.exists() {
        return Ok(out);
    }
    let canonical_root = fs::canonicalize(box_root).unwrap_or_else(|_| box_root.to_path_buf());
    walk_collect(&canonical_root, &canonical_root, policy, &mut out)?;
    out.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(out)
}

fn walk_collect(
    root: &Path,
    dir: &Path,
    policy: Option<&BoxPolicy>,
    out: &mut Vec<RecoveryEntry>,
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        // Skip symlinks/reparse points to prevent escape outside the sandbox.
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            // Skip internal metadata/snapshot directories.
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name == ".rustboxie" {
                    continue;
                }
            }
            walk_collect(root, &path, policy, out)?;
        } else if meta.is_file() {
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy();
            let ignored = policy
                .map(|p| p.is_recovery_ignored(&rel_str))
                .unwrap_or(false);
            out.push(RecoveryEntry {
                relative_path: rel.to_path_buf(),
                sandbox_path: path,
                size_bytes: meta.len(),
                ignored,
            });
        }
    }
    Ok(())
}

/// Safely recover sandbox files into `dest_dir`.
pub fn recover_to_dir(
    box_root: &Path,
    dest_dir: &Path,
    policy: Option<&BoxPolicy>,
    overwrite: bool,
    include_ignored: bool,
) -> Result<RecoveryReport> {
    let entries = scan_recoverable(box_root, policy)?;
    fs::create_dir_all(dest_dir)?;
    let mut report = RecoveryReport::default();

    for entry in entries {
        if entry.ignored && !include_ignored {
            report.skipped += 1;
            report.entries.push(entry);
            continue;
        }
        validate_safe_relative(&entry.relative_path)?;
        let target = dest_dir.join(&entry.relative_path);
        if target.exists() && !overwrite {
            report.skipped += 1;
            report.entries.push(entry);
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&entry.sandbox_path, &target)?;
        report.recovered += 1;
        report.entries.push(entry);
    }
    Ok(report)
}

pub fn validate_safe_relative(rel: &Path) -> Result<()> {
    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Error::PathTraversal(rel.to_string_lossy().into_owned()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_parent_traversal() {
        assert!(validate_safe_relative(Path::new("a/b/c.txt")).is_ok());
        assert!(validate_safe_relative(Path::new("../escape.txt")).is_err());
        assert!(validate_safe_relative(Path::new("a/../../escape.txt")).is_err());
    }
}
