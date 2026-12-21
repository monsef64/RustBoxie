//! Sandbox access rule evaluator, network/firewall policy, and security profile builder.

use crate::expand::{ExpandContext, Expander};
use crate::ini::IniConfig;
use crate::pattern::{matches_glob, matches_path_rule, Pattern};
use crate::templates::find_template;

/// Effective decision for a file/registry/IPC/window-class access check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessDecision {
    /// Redirected into the sandbox (copy-on-write default).
    Redirect,
    /// Direct host access permitted (`Open*Path` / `OpenWinClass`).
    AllowDirect,
    /// Read-only access to host path (`Read*Path`).
    ReadOnly,
    /// Write-only access (`Write*Path`).
    WriteOnly,
    /// Explicitly blocked (`Closed*Path` / `ClosedWinClass`).
    Deny,
}

/// Effective decision for a network/firewall check (`NetworkAccess`, `AllowDomain`, `BlockDomain`, `BlockPort`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkDecision {
    Allow,
    Deny,
}

#[derive(Clone, Debug)]
pub struct BoxSecurityProfile {
    pub box_name: String,
    pub enabled: bool,
    pub never_delete: bool,
    pub auto_delete: bool,
    pub auto_recover: bool,
    pub drop_admin_rights: bool,
    pub fake_admin_rights: bool,
    pub block_network_files: bool,
    pub block_internet: bool,
    pub allow_hard_drives: bool,
    pub disable_ipc_isolation: bool,
    pub privacy_mode: bool,
    pub app_compartment: bool,
    pub block_clipboard: bool,
    pub block_screenshots: bool,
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
    open_drives: Vec<u8>,
    read_drives: Vec<u8>,
    closed_drives: Vec<u8>,
    all_read_drives: bool,
    all_closed_drives: bool,
    open_key: Vec<Pattern>,
    closed_key: Vec<Pattern>,
    open_ipc: Vec<Pattern>,
    closed_ipc: Vec<Pattern>,
    open_win_class: Vec<Pattern>,
    closed_win_class: Vec<Pattern>,
    allow_domains: Vec<Pattern>,
    block_domains: Vec<Pattern>,
    block_ports: Vec<u16>,
    force_process: Vec<String>,
    linger_process: Vec<String>,
    recover_folders: Vec<String>,
    recover_ignore: Vec<Pattern>,
    auto_exec: Vec<String>,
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
        let mut open_drives: Vec<u8> = Vec::new();
        let mut read_drives: Vec<u8> = Vec::new();
        let mut closed_drives: Vec<u8> = Vec::new();
        let mut allow_hard_drives = get_bool("AllowHardDrives", false);
        let mut all_read_drives = false;
        let mut all_closed_drives = false;
        let mut open_key = Vec::new();
        let mut closed_key = Vec::new();
        let mut open_ipc = Vec::new();
        let mut closed_ipc = Vec::new();
        let mut open_win_class = Vec::new();
        let mut closed_win_class = Vec::new();
        let mut allow_domains = Vec::new();
        let mut block_domains = Vec::new();
        let mut block_ports = Vec::new();
        let mut force_process = Vec::new();
        let mut linger_process = Vec::new();
        let mut recover_folders = Vec::new();
        let mut recover_ignore = Vec::new();
        let mut auto_exec = Vec::new();

        let mut drop_admin = get_bool("DropAdminRights", false);
        let mut block_net = get_bool("BlockNetworkFiles", false);
        let mut privacy = get_bool("PrivacyMode", false);
        let mut compartment = get_bool("AppCompartment", false);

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
                        "openwinclass" => open_win_class.push(Pattern::new(&ev)),
                        "closedwinclass" => closed_win_class.push(Pattern::new(&ev)),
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

        for v in cfg.get_all(box_name, "OpenWinClass", false) {
            open_win_class.push(Pattern::new(&exp.expand(v)));
        }
        for v in cfg.get_all(box_name, "ClosedWinClass", false) {
            closed_win_class.push(Pattern::new(&exp.expand(v)));
        }
        for v in cfg.get_all(box_name, "AllowDomain", false) {
            allow_domains.push(Pattern::new(v.trim()));
        }
        for v in cfg.get_all(box_name, "BlockDomain", false) {
            block_domains.push(Pattern::new(v.trim()));
        }
        for v in cfg.get_all(box_name, "BlockPort", false) {
            for part in v.split(',') {
                if let Ok(port) = part.trim().parse::<u16>() {
                    block_ports.push(port);
                }
            }
        }

        for v in cfg.get_all(box_name, "ForceProcess", false) {
            force_process.push(exp.expand(v));
        }
        for v in cfg.get_all(box_name, "LingerProcess", false) {
            linger_process.push(exp.expand(v));
        }
        for v in cfg.get_all(box_name, "RecoverFolder", false) {
            recover_folders.push(exp.expand(v));
        }
        for v in cfg.get_all(box_name, "AutoExec", false) {
            auto_exec.push(exp.expand(v));
        }

        // Parse hard-drive access rules: OpenDrive, ReadDrive, ClosedDrive.
        // Each accepts comma-separated letters ("D", "D:", "D:\", or "*"/"all").
        let push_drive_list = |key: &str, dst: &mut Vec<u8>, all_flag: &mut bool| {
            for v in cfg.get_all(box_name, key, false) {
                for part in v.split(',') {
                    match parse_drive_spec(part) {
                        Some(DriveSpec::All) => *all_flag = true,
                        Some(DriveSpec::Letter(ch)) => {
                            if !dst.contains(&ch) {
                                dst.push(ch);
                            }
                        }
                        None => {}
                    }
                }
            }
        };
        push_drive_list("OpenDrive", &mut open_drives, &mut allow_hard_drives);
        push_drive_list("ReadDrive", &mut read_drives, &mut all_read_drives);
        push_drive_list("ClosedDrive", &mut closed_drives, &mut all_closed_drives);

        // Also check GlobalSettings if box section did not define them (additive with dedup).
        for (key, dst, all_flag) in [
            ("OpenDrive", &mut open_drives, &mut allow_hard_drives),
            ("ReadDrive", &mut read_drives, &mut all_read_drives),
            ("ClosedDrive", &mut closed_drives, &mut all_closed_drives),
        ] {
            for v in cfg.get_all("GlobalSettings", key, false) {
                for part in v.split(',') {
                    match parse_drive_spec(part) {
                        Some(DriveSpec::All) => *all_flag = true,
                        Some(DriveSpec::Letter(ch)) => {
                            if !dst.contains(&ch) {
                                dst.push(ch);
                            }
                        }
                        None => {}
                    }
                }
            }
        }
        open_drives.sort_unstable();
        read_drives.sort_unstable();
        closed_drives.sort_unstable();

        let block_internet = get_bool("BlockNetDevices", false)
            || cfg
                .get(box_name, "NetworkAccess", false)
                .map(|v| v.eq_ignore_ascii_case("Block") || v.eq_ignore_ascii_case("*,Block"))
                .unwrap_or(false);

        let profile = BoxSecurityProfile {
            box_name: box_name.to_string(),
            enabled: get_bool("Enabled", true),
            never_delete: get_bool("NeverDelete", false),
            auto_delete: get_bool("AutoDelete", false),
            auto_recover: get_bool("AutoRecover", false),
            drop_admin_rights: drop_admin,
            fake_admin_rights: get_bool("FakeAdminRights", false),
            block_network_files: block_net,
            block_internet,
            allow_hard_drives,
            disable_ipc_isolation: get_bool("DisableIpcIsolation", false),
            privacy_mode: privacy,
            app_compartment: compartment,
            block_clipboard: get_bool("BlockClipboard", false),
            block_screenshots: get_bool("BlockScreenCapture", false),
            process_number_limit: get_u64("ProcessNumberLimit").map(|n| n as u32),
            process_memory_limit_mb: get_u64("ProcessMemoryLimit"),
            total_memory_limit_mb: get_u64("TotalProcessMemoryLimit"),
            copy_limit_kb: get_u64("CopyLimitKb").unwrap_or(49_152),
            border_color: cfg.get(box_name, "BorderColor", false).map(|s| s.to_string()),
        };

        Self {
            profile,
            file_root_template: get_str(
                "FileRootPath",
                rustboxie_proto::RUSTBOXIE_DEFAULT_FILE_ROOT,
            ),
            key_root_template: get_str(
                "KeyRootPath",
                rustboxie_proto::RUSTBOXIE_DEFAULT_KEY_ROOT,
            ),
            ipc_root_template: get_str(
                "IpcRootPath",
                rustboxie_proto::RUSTBOXIE_DEFAULT_IPC_ROOT,
            ),
            open_file,
            closed_file,
            read_file,
            write_file,
            open_drives,
            read_drives,
            closed_drives,
            all_read_drives,
            all_closed_drives,
            open_key,
            closed_key,
            open_ipc,
            closed_ipc,
            open_win_class,
            closed_win_class,
            allow_domains,
            block_domains,
            block_ports,
            force_process,
            linger_process,
            recover_folders,
            recover_ignore,
            auto_exec,
            templates,
        }
    }

    /// Evaluate access policy for a drive letter (`'C'`, `'D'`, etc.).
    /// Precedence: `ClosedDrive` > `ReadDrive` > `OpenDrive` / `AllowHardDrives` > `Redirect`.
    pub fn eval_drive_access(&self, letter: char) -> AccessDecision {
        let upper = letter.to_ascii_uppercase() as u8;
        if !upper.is_ascii_uppercase() {
            return AccessDecision::Redirect;
        }
        if self.all_closed_drives || self.closed_drives.contains(&upper) {
            return AccessDecision::Deny;
        }
        if self.all_read_drives || self.read_drives.contains(&upper) {
            return AccessDecision::ReadOnly;
        }
        if self.profile.allow_hard_drives || self.open_drives.contains(&upper) {
            return AccessDecision::AllowDirect;
        }
        AccessDecision::Redirect
    }

    pub fn open_drives(&self) -> &[u8] {
        &self.open_drives
    }

    pub fn read_drives(&self) -> &[u8] {
        &self.read_drives
    }

    pub fn closed_drives(&self) -> &[u8] {
        &self.closed_drives
    }

    pub fn all_read_drives(&self) -> bool {
        self.all_read_drives
    }

    pub fn all_closed_drives(&self) -> bool {
        self.all_closed_drives
    }

    pub fn eval_file_access(&self, path: &str) -> AccessDecision {
        if self.profile.block_network_files && is_unc_network_path(path) {
            return AccessDecision::Deny;
        }
        if self.closed_file.iter().any(|p| p.matches_path_prefix(path)) {
            return AccessDecision::Deny;
        }
        let drive_decision = extract_drive_letter(path)
            .map(|d| self.eval_drive_access(d as char))
            .unwrap_or(AccessDecision::Redirect);
        if drive_decision == AccessDecision::Deny {
            return AccessDecision::Deny;
        }
        if self.read_file.iter().any(|p| p.matches_path_prefix(path)) {
            return AccessDecision::ReadOnly;
        }
        if drive_decision == AccessDecision::ReadOnly {
            return AccessDecision::ReadOnly;
        }
        if self.write_file.iter().any(|p| p.matches_path_prefix(path)) {
            return AccessDecision::WriteOnly;
        }
        if self.open_file.iter().any(|p| p.matches_path_prefix(path)) {
            return AccessDecision::AllowDirect;
        }
        drive_decision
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

    pub fn eval_win_class(&self, class_name: &str) -> AccessDecision {
        if self.closed_win_class.iter().any(|p| p.matches(class_name)) {
            return AccessDecision::Deny;
        }
        if self.open_win_class.iter().any(|p| p.matches(class_name)) {
            return AccessDecision::AllowDirect;
        }
        AccessDecision::Redirect
    }

    /// Evaluate firewall access for a `host` or `host:port` target.
    pub fn eval_network_access(&self, target: &str) -> NetworkDecision {
        let (host, port) = split_host_port(target);
        if let Some(p) = port {
            if self.block_ports.contains(&p) {
                return NetworkDecision::Deny;
            }
        }
        if self.block_domains.iter().any(|pat| pat.matches(host)) {
            return NetworkDecision::Deny;
        }
        if !self.allow_domains.is_empty() && self.allow_domains.iter().any(|pat| pat.matches(host))
        {
            return NetworkDecision::Allow;
        }
        if self.profile.block_internet {
            return NetworkDecision::Deny;
        }
        NetworkDecision::Allow
    }

    /// Check whether copying a file of `size_bytes` respects `CopyLimitKb`.
    #[inline]
    pub fn allows_copy_size(&self, size_bytes: u64) -> bool {
        if self.profile.copy_limit_kb == 0 {
            return true;
        }
        size_bytes <= self.profile.copy_limit_kb.saturating_mul(1024)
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

    pub fn auto_exec(&self) -> &[String] {
        &self.auto_exec
    }

    pub fn active_templates(&self) -> &[String] {
        &self.templates
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriveSpec {
    Letter(u8),
    All,
}

/// Parse a drive selector like `"D"`, `"d:"`, `"D:\\"`, `"*"`, or `"all"`.
pub fn parse_drive_spec(raw: &str) -> Option<DriveSpec> {
    let s = raw.trim();
    if s == "*" || s.eq_ignore_ascii_case("all") {
        return Some(DriveSpec::All);
    }
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    let b = s.as_bytes();
    if b.is_empty() || !b[0].is_ascii_alphabetic() {
        return None;
    }
    match b.len() {
        1 => Some(DriveSpec::Letter(b[0].to_ascii_uppercase())),
        2 if b[1] == b':' => Some(DriveSpec::Letter(b[0].to_ascii_uppercase())),
        3 if b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') => {
            Some(DriveSpec::Letter(b[0].to_ascii_uppercase()))
        }
        _ => None,
    }
}

/// Extract an uppercase ASCII drive letter from paths like `C:\...`, `d:/...`, or `\\?\E:\...`.
pub fn extract_drive_letter(path: &str) -> Option<u8> {
    let s = path.strip_prefix(r"\\?\").unwrap_or(path);
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        if b.len() == 2 || b[2] == b'\\' || b[2] == b'/' {
            return Some(b[0].to_ascii_uppercase());
        }
    }
    None
}

fn split_host_port(target: &str) -> (&str, Option<u16>) {
    if let Some((h, p)) = target.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h, Some(port));
        }
    }
    (target, None)
}

#[inline]
fn is_unc_network_path(path: &str) -> bool {
    (path.starts_with(r"\\") && !path.starts_with(r"\\?\") && !path.starts_with(r"\\.\"))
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
             NeverDelete=y\n\
             BlockNetworkFiles=y\n\
             DropAdminRights=y\n\
             OpenFilePath=C:\\Shared\n\
             ClosedFilePath=C:\\Shared\\Secrets\n\
             ReadFilePath=C:\\Docs\n\
             OpenWinClass=Notepad\n\
             ClosedWinClass=TaskManagerWindow\n\
             BlockDomain=*.tracker.example\n\
             BlockPort=25, 445\n\
             CopyLimitKb=1024\n\
             ForceProcess=browser.exe\n\
             Template=PrivacyMode\n",
        )
        .unwrap();
        let mut ctx = ExpandContext::for_box("Hardened");
        ctx.overrides.insert("personal".into(), r"C:\Users\me\Documents".into());
        let policy = BoxPolicy::from_config(&cfg, "Hardened", &ctx);

        assert!(policy.profile.drop_admin_rights);
        assert!(policy.profile.privacy_mode);
        assert!(policy.profile.never_delete);
        assert_eq!(policy.eval_file_access(r"C:\Shared\public.txt"), AccessDecision::AllowDirect);
        assert_eq!(policy.eval_file_access(r"C:\Shared\Secrets\key.pem"), AccessDecision::Deny);
        assert_eq!(policy.eval_file_access(r"C:\Docs\a.pdf"), AccessDecision::ReadOnly);
        assert_eq!(policy.eval_file_access(r"\\fileserver\share\x.docx"), AccessDecision::Deny);
        assert_eq!(policy.eval_file_access(r"C:\Windows\System32\calc.exe"), AccessDecision::Redirect);
        assert_eq!(policy.eval_file_access(r"C:\Users\me\Documents\tax.pdf"), AccessDecision::Deny);
        assert_eq!(policy.eval_win_class("Notepad"), AccessDecision::AllowDirect);
        assert_eq!(policy.eval_win_class("TaskManagerWindow"), AccessDecision::Deny);
        assert_eq!(policy.eval_network_access("ads.tracker.example:443"), NetworkDecision::Deny);
        assert_eq!(policy.eval_network_access("smtp.example.com:25"), NetworkDecision::Deny);
        assert_eq!(policy.eval_network_access("example.com:443"), NetworkDecision::Allow);
        assert!(policy.allows_copy_size(512 * 1024));
        assert!(!policy.allows_copy_size(2 * 1024 * 1024));
        assert!(policy.is_forced_process("Browser.exe"));
    }

    #[test]
    fn block_internet_respects_allow_domain_allowlist() {
        let cfg = IniConfig::parse_str(
            "[StrictNet]\n\
             NetworkAccess=Block\n\
             AllowDomain=*.rust-lang.org\n",
        )
        .unwrap();
        let policy = BoxPolicy::from_config(&cfg, "StrictNet", &ExpandContext::for_box("StrictNet"));
        assert_eq!(policy.eval_network_access("crates.rust-lang.org:443"), NetworkDecision::Allow);
        assert_eq!(policy.eval_network_access("evil.example:443"), NetworkDecision::Deny);
    }

    #[test]
    fn hard_drive_rules_support_allow_readonly_closed_and_precedence() {
        let cfg = IniConfig::parse_str(
            "[DrivesBox]\n\
             AllowHardDrives=y\n\
             ReadDrive=E:\n\
             ClosedDrive=F:\\\n\
             ClosedFilePath=D:\\Private\n",
        )
        .unwrap();
        let policy = BoxPolicy::from_config(&cfg, "DrivesBox", &ExpandContext::for_box("DrivesBox"));
        assert!(policy.profile.allow_hard_drives);
        assert_eq!(policy.eval_drive_access('D'), AccessDecision::AllowDirect);
        assert_eq!(policy.eval_drive_access('e'), AccessDecision::ReadOnly);
        assert_eq!(policy.eval_drive_access('F'), AccessDecision::Deny);
        assert_eq!(policy.eval_file_access(r"D:\Games\save.dat"), AccessDecision::AllowDirect);
        assert_eq!(policy.eval_file_access(r"\\?\d:/Projects/app.rs"), AccessDecision::AllowDirect);
        assert_eq!(policy.eval_file_access(r"D:\Private\keys.txt"), AccessDecision::Deny);
        assert_eq!(policy.eval_file_access(r"E:\Archive\photo.jpg"), AccessDecision::ReadOnly);
        assert_eq!(policy.eval_file_access(r"F:\Secret\db.sqlite"), AccessDecision::Deny);

        let selective = IniConfig::parse_str(
            "[OneDrive]\n\
             OpenDrive=D:, G\n",
        )
        .unwrap();
        let p2 = BoxPolicy::from_config(&selective, "OneDrive", &ExpandContext::for_box("OneDrive"));
        assert!(!p2.profile.allow_hard_drives);
        assert_eq!(p2.eval_file_access(r"C:\Temp\a.txt"), AccessDecision::Redirect);
        assert_eq!(p2.eval_file_access(r"D:\Work\a.txt"), AccessDecision::AllowDirect);
        assert_eq!(p2.eval_file_access(r"G:\Backup\a.txt"), AccessDecision::AllowDirect);
        assert_eq!(parse_drive_spec(r"\\?\d:\"), Some(DriveSpec::Letter(b'D')));
        assert_eq!(parse_drive_spec("all"), Some(DriveSpec::All));
        assert_eq!(parse_drive_spec("bad:"), None);
    }
}
