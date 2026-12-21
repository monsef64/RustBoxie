//! Variable expansion compatible with `core/drv/conf_expand.c`.
//!
//! Expands `%USER%`, `%SID%`, `%SANDBOX%`, `%SESSION%`, `%SystemDrive%`,
//! `%SystemRoot%`, `%ProgramFiles%`, `%AppData%`, `%Local AppData%`, `%Personal%`,
//! `%Desktop%`, `%AllUsersProfile%`, `%Tmpl.*%`, and OS environment variables.

use std::collections::HashMap;
use std::env;

use crate::ini::IniConfig;

#[derive(Clone, Debug)]
pub struct ExpandContext {
    pub user: String,
    pub sid: String,
    pub sandbox: String,
    pub session: u32,
    pub overrides: HashMap<String, String>,
}

impl Default for ExpandContext {
    fn default() -> Self {
        let user = env::var("USERNAME")
            .or_else(|_| env::var("USER"))
            .unwrap_or_else(|_| "user".to_string());
        Self {
            user,
            sid: "S-1-5-21-0-0-0-1000".to_string(),
            sandbox: "DefaultBox".to_string(),
            session: 1,
            overrides: HashMap::new(),
        }
    }
}

impl ExpandContext {
    pub fn for_box(sandbox: impl Into<String>) -> Self {
        Self {
            sandbox: sandbox.into(),
            ..Default::default()
        }
    }
}

pub struct Expander<'a> {
    pub ctx: &'a ExpandContext,
    pub config: Option<&'a IniConfig>,
}

impl<'a> Expander<'a> {
    pub fn new(ctx: &'a ExpandContext, config: Option<&'a IniConfig>) -> Self {
        Self { ctx, config }
    }

    pub fn expand(&self, input: &str) -> String {
        self.expand_depth(input, 0)
    }

    fn expand_depth(&self, input: &str, depth: usize) -> String {
        if depth > 8 || !input.contains('%') {
            return input.to_string();
        }
        let mut out = String::with_capacity(input.len() + 32);
        let bytes = input.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i] == b'%' {
                if let Some(rel_end) = input[i + 1..].find('%') {
                    let end = i + 1 + rel_end;
                    let var = &input[i + 1..end];
                    if var.is_empty() {
                        out.push('%');
                        i = end + 1;
                        continue;
                    }
                    if let Some(val) = self.resolve_var(var) {
                        out.push_str(&self.expand_depth(&val, depth + 1));
                        i = end + 1;
                        continue;
                    }
                }
            }
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn resolve_var(&self, name: &str) -> Option<String> {
        let lower = name.to_ascii_lowercase();
        if let Some(v) = self.ctx.overrides.get(&lower) {
            return Some(v.clone());
        }
        // Sandboxie core expansion tokens
        match lower.as_str() {
            "user" => return Some(self.ctx.user.clone()),
            "sid" => return Some(self.ctx.sid.clone()),
            "sandbox" => return Some(self.ctx.sandbox.clone()),
            "session" => return Some(self.ctx.session.to_string()),
            "systemdrive" => {
                if let Ok(v) = env::var("SystemDrive") {
                    return Some(v);
                }
                return Some(if cfg!(windows) { "C:" } else { "" }.to_string());
            }
            "systemroot" | "windir" => {
                if let Ok(v) = env::var("SystemRoot").or_else(|_| env::var("WINDIR")) {
                    return Some(v);
                }
                if cfg!(windows) {
                    return Some(r"C:\Windows".to_string());
                }
            }
            "local appdata" | "localappdata" => {
                if let Ok(v) = env::var("LOCALAPPDATA") {
                    return Some(v);
                }
                if let Ok(home) = env::var("HOME") {
                    return Some(format!("{home}/.local/share"));
                }
            }
            "appdata" => {
                if let Ok(v) = env::var("APPDATA") {
                    return Some(v);
                }
                if let Ok(home) = env::var("HOME") {
                    return Some(format!("{home}/.config"));
                }
            }
            "personal" => {
                if let Ok(prof) = env::var("USERPROFILE").or_else(|_| env::var("HOME")) {
                    let sep = if cfg!(windows) { '\\' } else { '/' };
                    return Some(format!("{prof}{sep}Documents"));
                }
            }
            "desktop" => {
                if let Ok(prof) = env::var("USERPROFILE").or_else(|_| env::var("HOME")) {
                    let sep = if cfg!(windows) { '\\' } else { '/' };
                    return Some(format!("{prof}{sep}Desktop"));
                }
            }
            "{374de290-123f-4565-9164-39c4925e467b}" => {
                if let Ok(prof) = env::var("USERPROFILE").or_else(|_| env::var("HOME")) {
                    let sep = if cfg!(windows) { '\\' } else { '/' };
                    return Some(format!("{prof}{sep}Downloads"));
                }
            }
            "allusersprofile" | "programdata" => {
                if let Ok(v) = env::var("ProgramData").or_else(|_| env::var("ALLUSERSPROFILE")) {
                    return Some(v);
                }
            }
            "temp" | "tmp" => {
                if let Ok(v) = env::var("TEMP").or_else(|_| env::var("TMP")) {
                    return Some(v);
                }
                return Some(env::temp_dir().to_string_lossy().into_owned());
            }
            _ => {}
        }

        // `[TemplateSettings]` lookup for `%Tmpl.*%`
        if lower.starts_with("tmpl.") {
            if let Some(cfg) = self.config {
                if let Some(v) = cfg.section("TemplateSettings").and_then(|s| s.get(name)) {
                    return Some(v.to_string());
                }
            }
        }

        // Direct INI override in box section or GlobalSettings
        if let Some(cfg) = self.config {
            if let Some(v) = cfg.get(&self.ctx.sandbox, name, false) {
                return Some(v.to_string());
            }
        }

        // Case-insensitive env var fallback
        if let Ok(v) = env::var(name) {
            return Some(v);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_sandboxie_variables_and_templates() {
        let cfg = IniConfig::parse_str(
            "[TemplateSettings]\nTmpl.Test=%Local AppData%\\MyApp\n",
        )
        .unwrap();
        let mut ctx = ExpandContext::for_box("WorkBox");
        ctx.user = "alice".into();
        ctx.sid = "S-1-5-21-42".into();
        ctx.session = 3;
        ctx.overrides.insert("systemdrive".into(), "C:".into());
        ctx.overrides.insert("local appdata".into(), r"C:\Users\alice\AppData\Local".into());

        let exp = Expander::new(&ctx, Some(&cfg));
        assert_eq!(
            exp.expand(r"%SystemDrive%\Sandbox\%USER%\%SANDBOX%"),
            r"C:\Sandbox\alice\WorkBox"
        );
        assert_eq!(
            exp.expand(r"\Sandbox\%SID%\Session_%SESSION%\%SANDBOX%"),
            r"\Sandbox\S-1-5-21-42\Session_3\WorkBox"
        );
        assert_eq!(
            exp.expand(r"%Tmpl.Test%\cache"),
            r"C:\Users\alice\AppData\Local\MyApp\cache"
        );
    }

    #[test]
    fn recursive_cycle_terminates_cleanly() {
        let mut ctx = ExpandContext::for_box("A");
        ctx.overrides.insert("loop".into(), "%LOOP%".into());
        let exp = Expander::new(&ctx, None);
        let _ = exp.expand("%LOOP%");
    }
}
