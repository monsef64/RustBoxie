//! Fast immutable sandbox snapshot / restore manager.
//!
//! Creates self-contained immutable copies so subsequent in-place writes inside the
//! active sandbox can never corrupt an existing snapshot.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rustboxie_conf::ini::is_valid_box_name;

use crate::error::{Error, Result};

#[derive(Clone, Debug)]
pub struct SnapshotInfo {
    pub name: String,
    pub path: PathBuf,
    pub created_at: u64,
    pub file_count: u64,
    pub total_bytes: u64,
}

pub struct SnapshotManager {
    snapshots_root: PathBuf,
}

impl SnapshotManager {
    pub fn new(box_root: &Path) -> Self {
        Self {
            snapshots_root: box_root.join(".rustboxie").join("snapshots"),
        }
    }

    pub fn create(&self, box_root: &Path, name: &str) -> Result<SnapshotInfo> {
        if !is_valid_box_name(name) {
            return Err(Error::InvalidBoxName(name.to_string()));
        }
        let dest = self.snapshots_root.join(name);
        if dest.exists() {
            return Err(Error::AlreadyExists(format!("snapshot '{name}'")));
        }
        fs::create_dir_all(&dest)?;
        let (file_count, total_bytes) = copy_tree_skip_meta(box_root, &dest, false)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = fs::write(dest.join(".snapshot_ts"), now.to_string());
        Ok(SnapshotInfo {
            name: name.to_string(),
            path: dest,
            created_at: now,
            file_count,
            total_bytes,
        })
    }

    pub fn list(&self) -> Result<Vec<SnapshotInfo>> {
        let mut out = Vec::new();
        if !self.snapshots_root.exists() {
            return Ok(out);
        }
        for entry in fs::read_dir(&self.snapshots_root)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let created_at = fs::read_to_string(path.join(".snapshot_ts"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let (file_count, total_bytes) = dir_stats(&path);
            out.push(SnapshotInfo {
                name,
                path,
                created_at,
                file_count,
                total_bytes,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn restore(&self, box_root: &Path, name: &str) -> Result<()> {
        let snap = self.snapshots_root.join(name);
        if !snap.is_dir() {
            return Err(Error::Message(format!("snapshot '{name}' not found")));
        }
        // Remove current box contents except `.rustboxie`.
        if box_root.exists() {
            for entry in fs::read_dir(box_root)? {
                let entry = entry?;
                let p = entry.path();
                if p.file_name().and_then(|n| n.to_str()) == Some(".rustboxie") {
                    continue;
                }
                if p.is_dir() {
                    fs::remove_dir_all(&p)?;
                } else {
                    fs::remove_file(&p)?;
                }
            }
        } else {
            fs::create_dir_all(box_root)?;
        }
        copy_tree_skip_meta(&snap, box_root, false)?;
        Ok(())
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        let snap = self.snapshots_root.join(name);
        if !snap.is_dir() {
            return Err(Error::Message(format!("snapshot '{name}' not found")));
        }
        fs::remove_dir_all(&snap)?;
        Ok(())
    }
}

pub fn copy_tree_skip_meta(src: &Path, dst: &Path, try_hardlink: bool) -> Result<(u64, u64)> {
    let mut files = 0u64;
    let mut bytes = 0u64;
    if !src.exists() {
        return Ok((0, 0));
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".rustboxie" || name_str == ".snapshot_ts" {
            continue;
        }
        let sp = entry.path();
        let dp = dst.join(&name);
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let (f, b) = copy_tree_skip_meta(&sp, &dp, try_hardlink)?;
            files += f;
            bytes += b;
        } else if meta.is_file() {
            if try_hardlink {
                if fs::hard_link(&sp, &dp).is_err() {
                    fs::copy(&sp, &dp)?;
                }
            } else {
                fs::copy(&sp, &dp)?;
            }
            files += 1;
            bytes += meta.len();
        }
    }
    Ok((files, bytes))
}

pub fn dir_stats(dir: &Path) -> (u64, u64) {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name();
        if name == ".snapshot_ts" {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let (f, b) = dir_stats(&p);
            files += f;
            bytes += b;
        } else if meta.is_file() {
            files += 1;
            bytes += meta.len();
        }
    }
    (files, bytes)
}
