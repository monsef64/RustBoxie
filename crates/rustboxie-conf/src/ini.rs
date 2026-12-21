//! Order-preserving `Sandboxie.ini` / `Templates.ini` parser and atomic writer.
//!
//! Preserves:
//! - Original section and setting order (just like `core/drv/conf.c`)
//! - Multi-value keys (repeated `Template=...`, `OpenFilePath=...`, etc.)
//! - Case-insensitive section & key lookups
//! - Source encoding (UTF-8, UTF-8 BOM, UTF-16LE BOM, UTF-16BE BOM)
//! - Comments/blank lines are safely skipped during parsing (compact representation)

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use rustboxie_proto::{CONF_LINE_LEN, CONF_MAX_LINES};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum IniEncoding {
    #[default]
    Utf8,
    Utf8Bom,
    Utf16LeBom,
    Utf16BeBom,
}

#[derive(Debug)]
pub enum IniError {
    Io(io::Error),
    TooManyLines(usize),
    InvalidEncoding(&'static str),
}

impl fmt::Display for IniError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IniError::Io(e) => write!(f, "IO error: {e}"),
            IniError::TooManyLines(n) => write!(f, "config exceeds max lines ({n} > {CONF_MAX_LINES})"),
            IniError::InvalidEncoding(msg) => write!(f, "invalid config encoding: {msg}"),
        }
    }
}

impl std::error::Error for IniError {}

impl From<io::Error> for IniError {
    fn from(e: io::Error) -> Self {
        IniError::Io(e)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigIssue {
    pub severity: &'static str,
    pub section: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IniSetting {
    pub name: String,
    pub value: String,
    pub from_template: bool,
}

#[derive(Clone, Debug, Default)]
pub struct IniSection {
    pub name: String,
    pub settings: Vec<IniSetting>,
    pub from_template: bool,
    index: HashMap<String, Vec<usize>>,
}

impl IniSection {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            settings: Vec::new(),
            from_template: false,
            index: HashMap::new(),
        }
    }

    fn rebuild_index(&mut self) {
        self.index.clear();
        for (i, s) in self.settings.iter().enumerate() {
            self.index
                .entry(s.name.to_ascii_lowercase())
                .or_default()
                .push(i);
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        let lower = key.to_ascii_lowercase();
        let idxs = self.index.get(&lower)?;
        idxs.first().map(|&i| self.settings[i].value.as_str())
    }

    pub fn get_all(&self, key: &str) -> Vec<&str> {
        let lower = key.to_ascii_lowercase();
        self.index
            .get(&lower)
            .map(|idxs| {
                idxs.iter()
                    .map(|&i| self.settings[i].value.as_str())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn get_bool(&self, key: &str, default: bool) -> bool {
        match self.get(key) {
            Some(v) => parse_sbie_bool(v, default),
            None => default,
        }
    }

    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(|v| v.trim().parse::<u64>().ok())
    }

    /// Replace all values for `key` with a single value (preserving position of first entry).
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        let value = value.into();
        let lower = key.to_ascii_lowercase();
        if let Some(idxs) = self.index.get(&lower) {
            if let Some(&first) = idxs.first() {
                self.settings[first].name = key;
                self.settings[first].value = value;
                self.settings[first].from_template = false;
                if idxs.len() > 1 {
                    let drop_set: Vec<usize> = idxs[1..].to_vec();
                    let mut keep = Vec::with_capacity(self.settings.len() - drop_set.len());
                    for (idx, item) in self.settings.drain(..).enumerate() {
                        if !drop_set.contains(&idx) {
                            keep.push(item);
                        }
                    }
                    self.settings = keep;
                    self.rebuild_index();
                }
                return;
            }
        }
        self.append(key, value);
    }

    /// Append a setting (allows duplicate multi-value keys like `OpenFilePath`).
    pub fn append(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        let value = value.into();
        let lower = key.to_ascii_lowercase();
        let idx = self.settings.len();
        self.settings.push(IniSetting {
            name: key,
            value,
            from_template: false,
        });
        self.index.entry(lower).or_default().push(idx);
    }

    /// Remove all values matching `key` (or only matching `value` if provided). Returns removed count.
    pub fn remove(&mut self, key: &str, value: Option<&str>) -> usize {
        let lower = key.to_ascii_lowercase();
        let before = self.settings.len();
        self.settings.retain(|s| {
            if s.name.to_ascii_lowercase() != lower {
                return true;
            }
            match value {
                Some(target) => !s.value.eq_ignore_ascii_case(target),
                None => false,
            }
        });
        let removed = before - self.settings.len();
        if removed > 0 {
            self.rebuild_index();
        }
        removed
    }
}

#[derive(Clone, Debug, Default)]
pub struct IniConfig {
    pub encoding: IniEncoding,
    pub sections: Vec<IniSection>,
    section_index: HashMap<String, usize>,
}

impl IniConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_file(path: &Path) -> Result<Self, IniError> {
        let bytes = fs::read(path)?;
        Self::parse_bytes(&bytes)
    }

    /// Load a `Sandboxie.ini` and recursively merge any `Include=` files relative to its directory.
    pub fn load_with_includes(path: &Path) -> Result<Self, IniError> {
        let mut cfg = Self::load_file(path)?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let includes: Vec<String> = cfg
            .section("GlobalSettings")
            .map(|g| g.get_all("Include").into_iter().map(|s| s.to_string()).collect())
            .unwrap_or_default();
        for inc in includes {
            let inc_path = {
                let p = Path::new(&inc);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    base_dir.join(p)
                }
            };
            if inc_path.is_file() {
                if let Ok(other) = Self::load_file(&inc_path) {
                    cfg.merge_from(other, true);
                }
            }
        }
        Ok(cfg)
    }

    /// Merge sections from another INI config (used for `Include=` and external `Templates.ini`).
    pub fn merge_from(&mut self, other: IniConfig, mark_from_template: bool) {
        for mut sec in other.sections {
            let idx = self.ensure_section(&sec.name);
            let target = &mut self.sections[idx];
            if mark_from_template && target.settings.is_empty() {
                target.from_template = true;
            }
            for mut setting in sec.settings.drain(..) {
                setting.from_template = mark_from_template;
                let lower = setting.name.to_ascii_lowercase();
                let pos = target.settings.len();
                target.settings.push(setting);
                target.index.entry(lower).or_default().push(pos);
            }
        }
    }

    /// Validate configuration and return human-readable warnings/errors.
    pub fn validate(&self) -> Vec<ConfigIssue> {
        let mut issues = Vec::new();
        for sec in &self.sections {
            let low = sec.name.to_ascii_lowercase();
            let is_special = low == "globalsettings"
                || low == "defaulttemplates"
                || low == "templatesettings"
                || low == "templatedefaultpaths"
                || low.starts_with("template_")
                || low.starts_with("usersettings_");
            if !is_special && !is_valid_box_name(&sec.name) {
                issues.push(ConfigIssue {
                    severity: "error",
                    section: sec.name.clone(),
                    message: "invalid box name (must be 1..=38 ASCII alphanumeric or '_')".to_string(),
                });
            }
            if !is_special {
                if let Some(lim) = sec.get("ProcessNumberLimit") {
                    if lim.trim().parse::<u32>().is_err() {
                        issues.push(ConfigIssue {
                            severity: "error",
                            section: sec.name.clone(),
                            message: format!("invalid ProcessNumberLimit '{lim}' (expected positive integer)"),
                        });
                    }
                }
                if let Some(ck) = sec.get("CopyLimitKb") {
                    if ck.trim().parse::<u64>().is_err() {
                        issues.push(ConfigIssue {
                            severity: "error",
                            section: sec.name.clone(),
                            message: format!("invalid CopyLimitKb '{ck}' (expected non-negative integer)"),
                        });
                    }
                }
            }
        }
        issues
    }

    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, IniError> {
        let (encoding, text) = decode_ini_bytes(bytes)?;
        let mut cfg = Self::parse_str(&text)?;
        cfg.encoding = encoding;
        Ok(cfg)
    }

    pub fn parse_str(text: &str) -> Result<Self, IniError> {
        let mut cfg = Self::new();
        let mut current_idx: Option<usize> = None;

        for (line_no, raw_line) in text.lines().enumerate() {
            if line_no >= CONF_MAX_LINES {
                return Err(IniError::TooManyLines(line_no + 1));
            }
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
                let name = line[1..line.len() - 1].trim();
                current_idx = Some(cfg.ensure_section(name));
                continue;
            }
            if let Some((key, val)) = line.split_once('=') {
                let key = key.trim();
                if key.is_empty() {
                    continue;
                }
                let val = val.trim();
                // Truncate absurdly long values per Sandboxie's CONF_LINE_LEN safety bound.
                let val = if val.chars().count() > CONF_LINE_LEN {
                    val.chars().take(CONF_LINE_LEN).collect::<String>()
                } else {
                    val.to_string()
                };
                let idx = match current_idx {
                    Some(i) => i,
                    None => {
                        let i = cfg.ensure_section("GlobalSettings");
                        current_idx = Some(i);
                        i
                    }
                };
                cfg.sections[idx].append(key, val);
            }
        }
        Ok(cfg)
    }

    pub fn save_file_atomic(&self, path: &Path) -> Result<(), IniError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let bytes = self.encode_bytes();
        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("sandboxie.ini"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        fs::write(&tmp_path, &bytes)?;
        // Windows `fs::rename` fails if destination exists on older filesystems; remove first if needed.
        #[cfg(windows)]
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn encode_bytes(&self) -> Vec<u8> {
        let text = self.to_ini_string();
        match self.encoding {
            IniEncoding::Utf8 => text.into_bytes(),
            IniEncoding::Utf8Bom => {
                let mut out = Vec::with_capacity(3 + text.len());
                out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
                out.extend_from_slice(text.as_bytes());
                out
            }
            IniEncoding::Utf16LeBom => {
                let mut out = Vec::with_capacity(2 + text.len() * 2);
                out.extend_from_slice(&[0xFF, 0xFE]);
                for unit in text.encode_utf16() {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                out
            }
            IniEncoding::Utf16BeBom => {
                let mut out = Vec::with_capacity(2 + text.len() * 2);
                out.extend_from_slice(&[0xFE, 0xFF]);
                for unit in text.encode_utf16() {
                    out.extend_from_slice(&unit.to_be_bytes());
                }
                out
            }
        }
    }

    pub fn to_ini_string(&self) -> String {
        let newline = if cfg!(windows) { "\r\n" } else { "\n" };
        let mut out = String::with_capacity(1024);
        for (idx, sec) in self.sections.iter().enumerate() {
            if sec.from_template {
                continue;
            }
            if idx > 0 && !out.is_empty() {
                out.push_str(newline);
            }
            out.push('[');
            out.push_str(&sec.name);
            out.push(']');
            out.push_str(newline);
            for setting in &sec.settings {
                if setting.from_template {
                    continue;
                }
                out.push_str(&setting.name);
                out.push('=');
                out.push_str(&setting.value);
                out.push_str(newline);
            }
        }
        out
    }

    pub fn section(&self, name: &str) -> Option<&IniSection> {
        let lower = name.to_ascii_lowercase();
        self.section_index.get(&lower).map(|&i| &self.sections[i])
    }

    pub fn section_mut(&mut self, name: &str) -> Option<&mut IniSection> {
        let lower = name.to_ascii_lowercase();
        let idx = *self.section_index.get(&lower)?;
        Some(&mut self.sections[idx])
    }

    pub fn ensure_section(&mut self, name: &str) -> usize {
        let lower = name.to_ascii_lowercase();
        if let Some(&idx) = self.section_index.get(&lower) {
            return idx;
        }
        let idx = self.sections.len();
        self.sections.push(IniSection::new(name));
        self.section_index.insert(lower, idx);
        idx
    }

    pub fn remove_section(&mut self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        let Some(&idx) = self.section_index.get(&lower) else {
            return false;
        };
        self.sections.remove(idx);
        self.section_index.clear();
        for (i, sec) in self.sections.iter().enumerate() {
            self.section_index.insert(sec.name.to_ascii_lowercase(), i);
        }
        true
    }

    /// Query a setting from `section`, falling back to `[GlobalSettings]` unless `no_global`.
    pub fn get(&self, section: &str, key: &str, no_global: bool) -> Option<&str> {
        if let Some(v) = self.section(section).and_then(|s| s.get(key)) {
            return Some(v);
        }
        if !no_global && !section.eq_ignore_ascii_case("GlobalSettings") {
            return self.section("GlobalSettings").and_then(|s| s.get(key));
        }
        None
    }

    /// Collect all values for `key` from `section` plus `[GlobalSettings]` (unless `no_global`).
    pub fn get_all(&self, section: &str, key: &str, no_global: bool) -> Vec<&str> {
        let mut out = Vec::new();
        if let Some(sec) = self.section(section) {
            out.extend(sec.get_all(key));
        }
        if !no_global && !section.eq_ignore_ascii_case("GlobalSettings") {
            if let Some(g) = self.section("GlobalSettings") {
                out.extend(g.get_all(key));
            }
        }
        out
    }

    /// Enumerate user-defined sandbox section names (excluding GlobalSettings, Template_*, UserSettings_*).
    pub fn box_names(&self) -> Vec<&str> {
        self.sections
            .iter()
            .filter(|s| {
                let low = s.name.to_ascii_lowercase();
                low != "globalsettings"
                    && low != "defaulttemplates"
                    && low != "templatesettings"
                    && low != "templatedefaultpaths"
                    && !low.starts_with("template_")
                    && !low.starts_with("usersettings_")
                    && is_valid_box_name(&s.name)
            })
            .map(|s| s.name.as_str())
            .collect()
    }
}

/// Exact Sandboxie `Box_IsValidName` rule (`core/drv/box.c`):
/// 1..=38 ASCII alphanumeric or underscore characters.
pub fn is_valid_box_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > rustboxie_proto::BOXNAME_MAX_LEN {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Parse Sandboxie boolean (`y`/`yes`/`true`/`1` vs `n`/`no`/`false`/`0`).
pub fn parse_sbie_bool(val: &str, default: bool) -> bool {
    let t = val.trim();
    if t.eq_ignore_ascii_case("y")
        || t.eq_ignore_ascii_case("yes")
        || t.eq_ignore_ascii_case("true")
        || t == "1"
    {
        true
    } else if t.eq_ignore_ascii_case("n")
        || t.eq_ignore_ascii_case("no")
        || t.eq_ignore_ascii_case("false")
        || t == "0"
    {
        false
    } else {
        default
    }
}

fn decode_ini_bytes(bytes: &[u8]) -> Result<(IniEncoding, String), IniError> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let s = std::str::from_utf8(&bytes[3..])
            .map_err(|_| IniError::InvalidEncoding("invalid UTF-8 after BOM"))?;
        return Ok((IniEncoding::Utf8Bom, s.to_string()));
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let body = &bytes[2..];
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16(&units)
            .map_err(|_| IniError::InvalidEncoding("invalid UTF-16LE"))?;
        return Ok((IniEncoding::Utf16LeBom, s));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let body = &bytes[2..];
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16(&units)
            .map_err(|_| IniError::InvalidEncoding("invalid UTF-16BE"))?;
        return Ok((IniEncoding::Utf16BeBom, s));
    }
    let s = std::str::from_utf8(bytes)
        .map_err(|_| IniError::InvalidEncoding("expected UTF-8 or UTF-16 BOM"))?;
    Ok((IniEncoding::Utf8, s.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_utf16le_bom_and_roundtrip() {
        let sample = "[GlobalSettings]\r\nEnabled=y\r\n[DefaultBox]\r\nOpenFilePath=C:\\Temp\r\nOpenFilePath=D:\\Work\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for u in sample.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let cfg = IniConfig::parse_bytes(&bytes).unwrap();
        assert_eq!(cfg.encoding, IniEncoding::Utf16LeBom);
        assert_eq!(cfg.box_names(), vec!["DefaultBox"]);
        let paths = cfg.get_all("DefaultBox", "openfilepath", true);
        assert_eq!(paths, vec![r"C:\Temp", r"D:\Work"]);
        let re = cfg.encode_bytes();
        let cfg2 = IniConfig::parse_bytes(&re).unwrap();
        assert_eq!(cfg2.get_all("DefaultBox", "OpenFilePath", true), paths);
    }

    #[test]
    fn preserves_section_order_and_updates_in_place() {
        let mut cfg = IniConfig::parse_str("[GlobalSettings]\nA=1\n[BoxB]\nX=1\n[BoxA]\nY=2\n").unwrap();
        cfg.section_mut("BoxB").unwrap().set("x", "99");
        assert_eq!(cfg.box_names(), vec!["BoxB", "BoxA"]);
        assert_eq!(cfg.get("BoxB", "X", true), Some("99"));
        assert_eq!(cfg.section_mut("BoxB").unwrap().remove("X", None), 1);
        assert_eq!(cfg.get("BoxB", "X", true), None);
    }

    #[test]
    fn box_name_validation_matches_driver() {
        assert!(is_valid_box_name("DefaultBox"));
        assert!(is_valid_box_name("Box_123"));
        assert!(!is_valid_box_name(""));
        assert!(!is_valid_box_name("Bad-Name"));
        assert!(!is_valid_box_name("Bad Name"));
        assert!(!is_valid_box_name(&"a".repeat(39)));
        assert!(is_valid_box_name(&"a".repeat(38)));
    }
}
