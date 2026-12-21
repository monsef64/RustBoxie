//! Lightweight line-oriented runtime state store (zero serde dependency).
//!
//! Format: `pid\tbox_name\timage\tstart_epoch_secs\tmode\n`

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::Result;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedProcess {
    pub pid: u32,
    pub box_name: String,
    pub image: String,
    pub started_at: u64,
    pub mode: String,
}

pub struct RuntimeState {
    path: PathBuf,
}

impl RuntimeState {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join("processes.tsv"),
        }
    }

    pub fn load(&self) -> Vec<TrackedProcess> {
        let Ok(text) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for line in text.lines() {
            let mut parts = line.splitn(5, '\t');
            let (Some(pid_s), Some(box_name), Some(image), Some(ts_s), Some(mode)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                continue;
            };
            if let (Ok(pid), Ok(started_at)) = (pid_s.parse::<u32>(), ts_s.parse::<u64>()) {
                out.push(TrackedProcess {
                    pid,
                    box_name: box_name.to_string(),
                    image: image.to_string(),
                    started_at,
                    mode: mode.to_string(),
                });
            }
        }
        out
    }

    pub fn save(&self, items: &[TrackedProcess]) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut buf = String::with_capacity(items.len() * 80);
        for p in items {
            let img = p.image.replace(['\t', '\n', '\r'], " ");
            buf.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                p.pid, p.box_name, img, p.started_at, p.mode
            ));
        }
        fs::write(&self.path, buf)?;
        Ok(())
    }

    pub fn record(&self, pid: u32, box_name: &str, image: &str, mode: &str) -> Result<()> {
        let mut items = self.load();
        items.retain(|p| p.pid != pid);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        items.push(TrackedProcess {
            pid,
            box_name: box_name.to_string(),
            image: image.to_string(),
            started_at: now,
            mode: mode.to_string(),
        });
        self.save(&items)
    }

    pub fn remove_pid(&self, pid: u32) -> Result<()> {
        let mut items = self.load();
        let before = items.len();
        items.retain(|p| p.pid != pid);
        if items.len() != before {
            self.save(&items)?;
        }
        Ok(())
    }

    pub fn remove_box(&self, box_name: &str) -> Result<()> {
        let mut items = self.load();
        let before = items.len();
        items.retain(|p| !p.box_name.eq_ignore_ascii_case(box_name));
        if items.len() != before {
            self.save(&items)?;
        }
        Ok(())
    }
}
