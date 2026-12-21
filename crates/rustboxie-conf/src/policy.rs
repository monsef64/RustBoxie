//! Sandbox access rule evaluator and security profile builder.

use crate::expand::{ExpandContext, Expander};
use crate::ini::IniConfig;
use crate::pattern::{matches_glob, matches_path_rule, Pattern};
use crate::templates::find_template;

/// Effective decision for a file/registry/IPC access check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessDecision {
    /// Redirected into the sandbox (copy-on-write default).
    Redirect,
    /// Direct host access permitted (`Open*Path`).
    AllowDirect,
    /// Read-only access to host path (`Read*Path`).
    ReadOnly,
    /// Write-only access (`Write*Path`).
    WriteOnly,
    /// Explicitly blocked (`Closed*Path`).
    Deny,
}

#[derive(Clone, Debug)]
pub struct BoxSecurityProfile {
    pub box_name: String,
    pub enabled: bool,
    pub auto_delete: bool,
    pub auto_recover: bool,
    pub drop_admin_rights: bool,
    pub fake_admin_rights: bool,
    pub block_network_files: bool,
    pub privacy_mode: bool,
    pub app_compartment: bool,
    pub block_clipboard: bool,
    pub process_number_limit: Option<u32>,
    pub process_memory_limit_mb: Option<u64>,
    pub total_memory_limit_mb: Option<u64>,
    pub copy_limit_kb: u64,
    pub border_color: Option<String>,
}

#[derive(Clone, Debug)]
pub struct BoxPolicy {
    pub profile: BoxSecurityProfile,
    pub file_root_template: String,
    pub key_root_template: String,
    pub ipc_root_template: String,
    open_file: Vec<Pattern>,
    closed_file: Vec<Pattern>,
    read_file: Vec<Pattern>,
    write_file: Vec<Pattern>,
    open_key: Vec<Pattern>,
    closed_key: Vec<Pattern>,
    open_ipc: Vec<Pattern>,
    closed_ipc: Vec<Pattern>,
    force_process: Vec<String>,
    linger_process: Vec<String>,
    recover_folders: Vec<String>,
    recover_ignore: Vec<Pattern>,
    templates: Vec<String>,
}

impl BoxPolicy {
    pub fn from_config(cfg: &IniConfig, box_name: &str, ctx: &ExpandContext) -> Self {
        let exp = Expander::new(ctx, Some(cfg));
        let sec = cfg.section(box_name);
        let glob = cfg.section("GlobalSettings");

        let get_bool = |key: &str, default: bool| -> bool {
            if let Some(s) = sec {
                if s.get(key).is_some() {
                    return s.get_bool(key, default);
                }
            }
            glob.map(|g| g.get_bool(key, default)).unwrap_or(default)
        };

        let get_u64 = |key: &str| -> Option<u64> {
            sec.and_then(|s| s.get_u64(key))
                .or_else(|| glob.and_then(|g| g.get_u64(key)))
        };

        let get_str = |key: &str, default: &str| -> String {
            cfg.get(box_name, key, false)
                .unwrap_or(default)
                .to_string()
        };

        let templates: Vec<String> = cfg
            .get_all(box_name, "Template", false)
            .into_iter()
            .map(|s| s.to_string())
            .collect();

        let mut open_file = Vec::new();
        let mut closed_file = Vec::new();
        let mut read_file = Vec::new();
        let mut write_file = Vec::new();
        let mut open_key = Vec::new();
        let mut closed_key = Vec::new();
        let mut open_ipc = Vec::new();
        let mut closed_ipc = Vec::new();
        let mut force_process = Vec::new();
        let mut linger_process = Vec::new();
        let mut recover_folders = Vec::new();
        let mut recover_ignore = Vec::new();

        let mut drop_admin = get_bool("DropAdminRights", false);
        let mut block_net = get_bool("BlockNetworkFiles", false);
        let mut privacy = get_bool("PrivacyMode", false);
        let mut compartment = get_bool("AppCompartment", false);

        // Apply active built-in templates first (box-specific rules can extend/override).
        for tname in &templates {
            if let Some(tpl) = find_template(tname) {
                for &(k, v) in tpl.rules {
                    let ev = exp.expand(v);
                    match k.to_ascii_lowercase().as_str() {
                        "openfilepath" => open_file.push(Pattern::for_path(&ev)),
                        "closedfilepath" => closed_file.push(Pattern::for_path(&ev)),
                        "openkeypath" => open_key.push(Pattern::for_path(&ev)),
                        "closedkeypath" => closed_key.push(Pattern::for_path(&ev)),
                        "openipcpath" => open_ipc.push(Pattern::for_path(&ev)),
                        "closedipcpath" => closed_ipc.push(Pattern::for_path(&ev)),
                        "lingerprocess" => linger_process.push(ev),
                        "autorecoverignore" => recover_ignore.push(Pattern::for_path(&ev)),
                        "dropadminrights" => drop_admin |= ev.eq_ignore_ascii_case("y"),
                        "blocknetworkfiles" => block_net |= ev.eq_ignore_ascii_case("y"),
                        "privacymode" => privacy |= ev.eq_ignore_ascii_case("y"),
                        "appcompartment" => compartment |= ev.eq_ignore_ascii_case("y"),
                        _ => {}
                    }
                }
            }
        }

        let push_paths = |key: &str, dst: &mut Vec<Pattern>| {
            for v in cfg.get_all(box_name, key, false) {
                dst.push(Pattern::for_path(&exp.expand(v)));
            }
        };
        push_paths("OpenFilePath", &mut open_file);
        push_paths("OpenPipePath", &mut open_file);
        push_paths("ClosedFilePath", &mut closed_file);
        push_paths("ClosedPipePath", &mut closed_file);
        push_paths("ReadFilePath", &mut read_file);
        push_paths("WriteFilePath", &mut write_file);
        push_paths("OpenKeyPath", &mut open_key);
        push_paths("ClosedKeyPath", &mut closed_key);
        push_paths("OpenIpcPath", &mut open_ipc);
        push_paths("ClosedIpcPath", &mut closed_ipc);
        push_paths("AutoRecoverIgnore", &mut recover_ignore);

        for v in cfg.get_all(box_name, "ForceProcess", false) {
            force_process.push(exp.expand(v));
        }
        for v in cfg.get_all(box_name, "LingerProcess", false) {
            linger_process.push(exp.expand(v));
        }
        for v in cfg.get_all(box_name, "RecoverFolder", false) {
            recover_folders.push(exp.expand(v));
        }

        let profile = BoxSecurityProfile {
            box_name: box_name.to_string(),
            enabled: get_bool("Enabled", true),
            auto_delete: get_bool("AutoDelete", false),
            auto_recover: get_bool("AutoRecover", false),
            drop_admin_rights: drop_admin,
            fake_admin_rights: get_bool("FakeAdminRights", false),
            block_network_files: block_net,
            privacy_mode: privacy,
            app_compartment: compartment,
            block_clipboard: get_bool("BlockClipboard", false),
            process_number_limit: get_u64("ProcessNumberLimit").map(|n| n as u32),
            process_memory_limit_mb: get_u64("ProcessMemoryLimit"),
            total_memory_limit_mb: get_u64("TotalProcessMemoryLimit"),
            copy_limit_kb: get_u64("CopyLimitKb").unwrap_or(49_152),
            border_color: cfg.get(box_name, "BorderColor", false).map(|s| s.to_string()),
        };

        Self {
            profile,
            file_root_template: get_str("FileRootPath", r"%SystemDrive%\Sandbox\%USER%\%SANDBOX%"),
            key_root_template: get_str("KeyRootPath", r"\REGISTRY\USER\Sandbox_%USER%_%SANDBOX%"),
            ipc_root_template: get_str(
                "IpcRootPath",
                r"\Sandbox\%USER%\%SANDBOX%\Session_%SESSION%",
            ),
            open_file,
            closed_file,
            read_file,
            write_file,
            open_key,
            closed_key,
            open_ipc,
            closed_ipc,
            force_process,
            linger_process,
            recover_folders,
            recover_ignore,
            templates,
        }
    }

    pub fn eval_file_access(&self, path: &str) -> AccessDecision {
        // Closed always wins (Sandboxie security invariant).
        if self.profile.block_network_files && is_unc_network_path(path) {
            return AccessDecision::Deny;
        }
        if self.closed_file.iter().any(|p| p.matches_path_prefix(path)) {
            return AccessDecision::Deny;
        }
        if self.read_file.iter().any(|p| p.matches_path_prefix(path)) {
            return AccessDecision::ReadOnly;
        }
        if self.write_file.iter().any(|p| p.matches_path_prefix(path)) {
            return AccessDecision::WriteOnly;
        }
        if self.open_file.iter().any(|p| p.matches_path_prefix(path)) {
            return AccessDecision::AllowDirect;
        }
        AccessDecision::Redirect
    }

    pub fn eval_key_access(&self, key_path: &str) -> AccessDecision {
        if self.closed_key.iter().any(|p| p.matches_path_prefix(key_path)) {
            return AccessDecision::Deny;
        }
        if self.open_key.iter().any(|p| p.matches_path_prefix(key_path)) {
            return AccessDecision::AllowDirect;
        }
        AccessDecision::Redirect
    }

    pub fn eval_ipc_access(&self, ipc_path: &str) -> AccessDecision {
        if self.closed_ipc.iter().any(|p| p.matches_path_prefix(ipc_path)) {
            return AccessDecision::Deny;
        }
        if self.open_ipc.iter().any(|p| p.matches_path_prefix(ipc_path)) {
            return AccessDecision::AllowDirect;
        }
        AccessDecision::Redirect
    }

    pub fn is_forced_process(&self, image_name: &str) -> bool {
        self.force_process
            .iter()
            .any(|p| matches_glob(p, image_name) || matches_path_rule(p, image_name))
    }

    pub fn is_linger_process(&self, image_name: &str) -> bool {
        self.linger_process.iter().any(|p| matches_glob(p, image_name))
    }

    pub fn is_recovery_ignored(&self, path: &str) -> bool {
        self.recover_ignore.iter().any(|p| p.matches_path_prefix(path))
    }

    pub fn recover_folders(&self) -> &[String] {
        &self.recover_folders
    }

    pub fn active_templates(&self) -> &[String] {
        &self.templates
    }
}

#[inline]
fn is_unc_network_path(path: &str) -> bool {
    path.starts_with(r"\\") && !path.starts_with(r"\\?\") && !path.starts_with(r"\\.\")
        || path.starts_with("//")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_rules_override_open_and_block_network_files() {
        let cfg = IniConfig::parse_str(
            "[Hardened]\n\
             Enabled=y\n\
             BlockNetworkFiles=y\n\
             DropAdminRights=y\n\
             OpenFilePath=C:\\Shared\n\
             ClosedFilePath=C:\\Shared\\Secrets\n\
             ReadFilePath=C:\\Docs\n\
             ForceProcess=browser.exe\n\
             Template=PrivacyMode\n",
        )
        .unwrap();
        let mut ctx = ExpandContext::for_box("Hardened");
        ctx.overrides.insert("personal".into(), r"C:\Users\me\Documents".into());
        let policy = BoxPolicy::from_config(&cfg, "Hardened", &ctx);

        assert!(policy.profile.drop_admin_rights);
        assert!(policy.profile.privacy_mode);
        assert_eq!(policy.eval_file_access(r"C:\Shared\public.txt"), AccessDecision::AllowDirect);
        assert_eq!(policy.eval_file_access(r"C:\Shared\Secrets\key.pem"), AccessDecision::Deny);
        assert_eq!(policy.eval_file_access(r"C:\Docs\a.pdf"), AccessDecision::ReadOnly);
        assert_eq!(policy.eval_file_access(r"\\fileserver\share\x.docx"), AccessDecision::Deny);
        assert_eq!(policy.eval_file_access(r"C:\Windows\System32\calc.exe"), AccessDecision::Redirect);
        assert_eq!(policy.eval_file_access(r"C:\Users\me\Documents\tax.pdf"), AccessDecision::Deny);
        assert!(policy.is_forced_process("Browser.exe"));
    }
}
