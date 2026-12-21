//! High-level sandbox lifecycle manager (`create`, `list`, `info`, `delete`, `run`, `export`, `import`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use rustboxie_conf::ini::is_valid_box_name;
use rustboxie_conf::{BoxPolicy, ExpandContext, Expander, IniConfig};

use crate::error::{Error, Result};
use crate::manifest::RuntimeState;
use crate::snapshot::{copy_tree_skip_meta, dir_stats, SnapshotManager};

#[derive(Clone, Debug)]
pub struct BoxPaths {
    pub file_root: PathBuf,
    pub key_root: String,
    pub ipc_root: String,
    pub user_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub appdata_dir: PathBuf,
    pub local_appdata_dir: PathBuf,
}

#[derive(Clone, Debug)]
pub struct BoxInfo {
    pub name: String,
    pub enabled: bool,
    pub auto_delete: bool,
    pub drop_admin_rights: bool,
    pub privacy_mode: bool,
    pub app_compartment: bool,
    pub block_network_files: bool,
    pub file_root: PathBuf,
    pub exists_on_disk: bool,
    pub file_count: u64,
    pub total_bytes: u64,
    pub process_count: usize,
}

#[derive(Clone, Debug, Default)]
pub struct RunOptions {
    pub box_name: String,
    pub program: String,
    pub args: Vec<String>,
    pub workdir: Option<PathBuf>,
    pub wait: bool,
    pub use_appcontainer: bool,
    pub drop_admin: bool,
    pub low_integrity: bool,
    pub private_desktop: bool,
    pub inject_hook: bool,
    pub env_overrides: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct RunResult {
    pub pid: u32,
    pub box_name: String,
    pub mode: String,
    pub exit_code: Option<i32>,
}

pub struct BoxManager {
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub config: IniConfig,
}

impl BoxManager {
    pub fn default_config_path() -> PathBuf {
        if let Ok(p) = env::var("RUSTBOXIE_CONFIG") {
            return PathBuf::from(p);
        }
        // Portable mode: if RustBoxie.ini sits right beside the executable, use it.
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                let portable = dir.join(rustboxie_proto::RUSTBOXIE_INI_FILE);
                if portable.exists() {
                    return portable;
                }
            }
        }
        #[cfg(windows)]
        {
            // Strictly isolated from C:\Windows\Sandboxie.ini so both products coexist safely.
            if let Ok(ad) = env::var("APPDATA") {
                return PathBuf::from(ad)
                    .join(rustboxie_proto::RUSTBOXIE_INSTALL_DIR_NAME)
                    .join(rustboxie_proto::RUSTBOXIE_INI_FILE);
            }
            if let Ok(pd) = env::var("ProgramData") {
                return PathBuf::from(pd)
                    .join(rustboxie_proto::RUSTBOXIE_INSTALL_DIR_NAME)
                    .join(rustboxie_proto::RUSTBOXIE_INI_FILE);
            }
            PathBuf::from(r"C:\RustBoxie\RustBoxie.ini")
        }
        #[cfg(not(windows))]
        {
            let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            PathBuf::from(home)
                .join(".config")
                .join("rustboxie")
                .join(rustboxie_proto::RUSTBOXIE_INI_FILE)
        }
    }

    pub fn default_state_dir() -> PathBuf {
        if let Ok(p) = env::var("RUSTBOXIE_STATE") {
            return PathBuf::from(p);
        }
        #[cfg(windows)]
        {
            if let Ok(la) = env::var("LOCALAPPDATA") {
                return PathBuf::from(la).join("RustBoxie");
            }
            PathBuf::from(r"C:\RustBoxie\state")
        }
        #[cfg(not(windows))]
        {
            let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            PathBuf::from(home).join(".local").join("share").join("rustboxie")
        }
    }

    pub fn open(config_path: Option<PathBuf>) -> Result<Self> {
        let config_path = config_path.unwrap_or_else(Self::default_config_path);
        let state_dir = Self::default_state_dir();
        let config = if config_path.exists() {
            IniConfig::load_with_includes(&config_path)?
        } else {
            default_config()
        };
        Ok(Self {
            config_path,
            state_dir,
            config,
        })
    }

    pub fn save_config(&self) -> Result<()> {
        self.config.save_file_atomic(&self.config_path)?;
        Ok(())
    }

    pub fn state(&self) -> RuntimeState {
        RuntimeState::new(&self.state_dir)
    }

    pub fn expand_ctx(&self, box_name: &str) -> ExpandContext {
        let mut ctx = ExpandContext::for_box(box_name);
        #[cfg(windows)]
        {
            if let Some(sid) = crate::windows::isolation::current_user_sid() {
                ctx.sid = sid;
            }
            ctx.session = crate::windows::isolation::current_session_id();
        }
        ctx
    }

    pub fn resolve_policy(&self, box_name: &str) -> BoxPolicy {
        let ctx = self.expand_ctx(box_name);
        BoxPolicy::from_config(&self.config, box_name, &ctx)
    }

    pub fn resolve_paths(&self, box_name: &str) -> BoxPaths {
        let ctx = self.expand_ctx(box_name);
        let policy = BoxPolicy::from_config(&self.config, box_name, &ctx);
        let exp = Expander::new(&ctx, Some(&self.config));

        let mut file_root_str = exp.expand(&policy.file_root_template);
        // Strip NT kernel prefix `\??\` for user-mode Win32 paths.
        if let Some(stripped) = file_root_str.strip_prefix(r"\??\") {
            file_root_str = stripped.to_string();
        }
        #[cfg(not(windows))]
        {
            // Normalize Windows-style default root on non-Windows hosts for testing/CLI parity.
            if file_root_str.starts_with(r"\RustBoxie\")
                || file_root_str.starts_with(r"C:\RustBoxie\")
                || file_root_str.starts_with(r"\Sandbox\")
                || file_root_str.starts_with(r"C:\Sandbox\")
            {
                file_root_str = self
                    .state_dir
                    .join("sandboxes")
                    .join(box_name)
                    .to_string_lossy()
                    .into_owned();
            } else {
                file_root_str = file_root_str.replace('\\', "/");
            }
        }
        let file_root = PathBuf::from(file_root_str);
        let user_dir = file_root.join("user").join("current");
        let temp_dir = user_dir.join("Temp");
        let appdata_dir = user_dir.join("AppData").join("Roaming");
        let local_appdata_dir = user_dir.join("AppData").join("Local");

        BoxPaths {
            file_root,
            key_root: exp.expand(&policy.key_root_template),
            ipc_root: exp.expand(&policy.ipc_root_template),
            user_dir,
            temp_dir,
            appdata_dir,
            local_appdata_dir,
        }
    }

    pub fn ensure_box_dirs(&self, box_name: &str) -> Result<BoxPaths> {
        let paths = self.resolve_paths(box_name);
        fs::create_dir_all(&paths.temp_dir)?;
        fs::create_dir_all(&paths.appdata_dir)?;
        fs::create_dir_all(&paths.local_appdata_dir)?;
        fs::create_dir_all(paths.file_root.join(".rustboxie"))?;
        Ok(paths)
    }

    pub fn create_box(&mut self, name: &str, isolated_preset: bool) -> Result<BoxPaths> {
        if !is_valid_box_name(name) {
            return Err(Error::InvalidBoxName(name.to_string()));
        }
        if self.config.section(name).is_some() {
            return Err(Error::AlreadyExists(format!("sandbox '{name}'")));
        }
        let idx = self.config.ensure_section(name);
        let sec = &mut self.config.sections[idx];
        sec.set("Enabled", "y");
        if isolated_preset {
            sec.set("AutoDelete", "y");
            sec.set("DropAdminRights", "y");
            sec.set("BlockNetworkFiles", "y");
            sec.set("PrivacyMode", "y");
            sec.set("AppCompartment", "y");
            sec.set("BorderColor", "#FF4444,ttl");
            sec.append("Template", "StrictIsolation");
        } else {
            sec.set("AutoRecover", "y");
            sec.set("BlockNetworkFiles", "y");
            sec.set("BorderColor", "#00FFFF,ttl");
        }
        self.save_config()?;
        self.ensure_box_dirs(name)
    }

    pub fn delete_box(&mut self, name: &str, remove_config: bool) -> Result<()> {
        self.delete_box_ex(name, remove_config, false)
    }

    pub fn delete_box_ex(&mut self, name: &str, remove_config: bool, force: bool) -> Result<()> {
        if !is_valid_box_name(name) {
            return Err(Error::InvalidBoxName(name.to_string()));
        }
        let policy = self.resolve_policy(name);
        if policy.profile.never_delete && !force {
            return Err(Error::Message(format!(
                "sandbox '{name}' has NeverDelete=y enabled (pass --force to override)"
            )));
        }
        let paths = self.resolve_paths(name);
        if paths.file_root.exists() {
            fs::remove_dir_all(&paths.file_root)?;
        }
        let _ = self.state().remove_box(name);
        if remove_config {
            self.config.remove_section(name);
            self.save_config()?;
        }
        Ok(())
    }

    pub fn list_boxes(&self) -> Vec<BoxInfo> {
        let tracked = self.state().load();
        self.config
            .box_names()
            .into_iter()
            .map(|name| {
                let policy = self.resolve_policy(name);
                let paths = self.resolve_paths(name);
                let exists_on_disk = paths.file_root.exists();
                let (file_count, total_bytes) = if exists_on_disk {
                    dir_stats(&paths.file_root)
                } else {
                    (0, 0)
                };
                let process_count = tracked
                    .iter()
                    .filter(|p| p.box_name.eq_ignore_ascii_case(name))
                    .count();
                BoxInfo {
                    name: name.to_string(),
                    enabled: policy.profile.enabled,
                    auto_delete: policy.profile.auto_delete,
                    drop_admin_rights: policy.profile.drop_admin_rights,
                    privacy_mode: policy.profile.privacy_mode,
                    app_compartment: policy.profile.app_compartment,
                    block_network_files: policy.profile.block_network_files,
                    file_root: paths.file_root,
                    exists_on_disk,
                    file_count,
                    total_bytes,
                    process_count,
                }
            })
            .collect()
    }

    pub fn box_info(&self, name: &str) -> Result<BoxInfo> {
        if self.config.section(name).is_none() {
            return Err(Error::BoxNotFound(name.to_string()));
        }
        self.list_boxes()
            .into_iter()
            .find(|b| b.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| Error::BoxNotFound(name.to_string()))
    }

    pub fn snapshots(&self, name: &str) -> SnapshotManager {
        let paths = self.resolve_paths(name);
        SnapshotManager::new(&paths.file_root)
    }

    pub fn export_box(&self, name: &str, dest_dir: &Path) -> Result<(u64, u64)> {
        if self.config.section(name).is_none() {
            return Err(Error::BoxNotFound(name.to_string()));
        }
        let paths = self.resolve_paths(name);
        fs::create_dir_all(dest_dir)?;
        let files_dir = dest_dir.join("files");
        let (files, bytes) = copy_tree_skip_meta(&paths.file_root, &files_dir, false)?;
        let mut exported_cfg = IniConfig::new();
        if let Some(sec) = self.config.section(name) {
            exported_cfg.sections.push(sec.clone());
        }
        let box_ini = dest_dir.join("box.ini");
        exported_cfg.save_file_atomic(&box_ini)?;

        // Write pure-Rust SHA-256 manifest for tamper/integrity verification.
        let mut manifest = String::new();
        if let Ok(h) = crate::sha256::sha256_file_hex(&box_ini) {
            manifest.push_str(&format!("{h}  box.ini\n"));
        }
        let entries = crate::recovery::scan_recoverable(&files_dir, None)?;
        for e in entries {
            if let Ok(h) = crate::sha256::sha256_file_hex(&e.sandbox_path) {
                let rel = e.relative_path.to_string_lossy().replace('\\', "/");
                manifest.push_str(&format!("{h}  files/{rel}\n"));
            }
        }
        fs::write(dest_dir.join("manifest.sha256"), manifest)?;
        Ok((files, bytes))
    }

    /// Verify all SHA-256 entries inside an exported sandbox directory.
    /// Returns `(ok_count, failed_files)`.
    pub fn verify_export(src_dir: &Path) -> Result<(usize, Vec<String>)> {
        let manifest_path = src_dir.join("manifest.sha256");
        let text = fs::read_to_string(&manifest_path)?;
        let mut ok_count = 0usize;
        let mut failed = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((expected, rel)) = line.split_once("  ") else {
                continue;
            };
            let rel_path = Path::new(rel);
            crate::recovery::validate_safe_relative(rel_path)?;
            let full = src_dir.join(rel_path);
            match crate::sha256::sha256_file_hex(&full) {
                Ok(actual) if actual.eq_ignore_ascii_case(expected) => ok_count += 1,
                _ => failed.push(rel.to_string()),
            }
        }
        Ok((ok_count, failed))
    }

    pub fn import_box(&mut self, name: &str, src_dir: &Path) -> Result<(u64, u64)> {
        if !is_valid_box_name(name) {
            return Err(Error::InvalidBoxName(name.to_string()));
        }
        let box_ini = src_dir.join("box.ini");
        if box_ini.exists() {
            let imported = IniConfig::load_file(&box_ini)?;
            if let Some(sec) = imported.sections.first() {
                let mut cloned = sec.clone();
                cloned.name = name.to_string();
                self.config.remove_section(name);
                let idx = self.config.ensure_section(name);
                self.config.sections[idx] = cloned;
                self.save_config()?;
            }
        } else if self.config.section(name).is_none() {
            self.create_box(name, false)?;
        }
        let paths = self.ensure_box_dirs(name)?;
        copy_tree_skip_meta(&src_dir.join("files"), &paths.file_root, false)
    }

    pub fn run(&self, opts: &RunOptions) -> Result<RunResult> {
        if !is_valid_box_name(&opts.box_name) {
            return Err(Error::InvalidBoxName(opts.box_name.clone()));
        }
        let policy = self.resolve_policy(&opts.box_name);
        if !policy.profile.enabled {
            return Err(Error::BoxDisabled(opts.box_name.clone()));
        }
        let paths = self.ensure_box_dirs(&opts.box_name)?;

        #[cfg(windows)]
        let res = crate::windows::isolation::launch_sandboxed(opts, &policy, &paths)?;

        #[cfg(not(windows))]
        let res = crate::sys_stub::launch_sandboxed(opts, &policy, &paths)?;

        let _ = self
            .state()
            .record(res.pid, &opts.box_name, &opts.program, &res.mode);
        if opts.wait {
            let _ = self.state().remove_pid(res.pid);
            if policy.profile.auto_delete && paths.file_root.exists() {
                let _ = fs::remove_dir_all(&paths.file_root);
            }
        }
        Ok(res)
    }
}

pub fn default_config() -> IniConfig {
    let text = "\
[GlobalSettings]
FileRootPath=%SystemDrive%\\RustBoxie\\%USER%\\%SANDBOX%
KeyRootPath=\\REGISTRY\\USER\\RustBoxie_%USER%_%SANDBOX%
IpcRootPath=\\RustBoxie\\%USER%\\%SANDBOX%\\Session_%SESSION%
Template=WindowsExplorer
Template=COM
Template=RpcPortBindings
Template=SpecialImages
Template=BlockSoftwareUpdaters

[DefaultBox]
Enabled=y
AutoRecover=y
BlockNetworkFiles=y
BorderColor=#00FFFF,ttl
Template=AutoRecoverIgnore

[IsolatedBox]
Enabled=y
AutoDelete=y
DropAdminRights=y
BlockNetworkFiles=y
PrivacyMode=y
AppCompartment=y
BorderColor=#FF4444,ttl
ProcessNumberLimit=32
TotalProcessMemoryLimit=1024
";
    IniConfig::parse_str(text).expect("built-in default config is valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn lifecycle_create_snapshot_recover_export_delete() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = env::temp_dir().join(format!("rustboxie_test_{nonce}"));
        let cfg_path = tmp.join("RustBoxie.ini");
        let mut mgr = BoxManager::open(Some(cfg_path)).unwrap();
        mgr.state_dir = tmp.join("state");
        let g = mgr.config.ensure_section("GlobalSettings");
        mgr.config.sections[g].set(
            "FileRootPath",
            tmp.join("boxes").join("%SANDBOX%").to_string_lossy().into_owned(),
        );
        mgr.save_config().unwrap();

        let paths = mgr.create_box("TestBox", true).unwrap();
        assert!(paths.temp_dir.exists());
        let sample = paths.user_dir.join("hello.txt");
        fs::write(&sample, b"isolated data").unwrap();

        let snap = mgr.snapshots("TestBox").create(&paths.file_root, "s1").unwrap();
        assert_eq!(snap.file_count, 1);

        fs::write(&sample, b"mutated").unwrap();
        mgr.snapshots("TestBox").restore(&paths.file_root, "s1").unwrap();
        assert_eq!(fs::read(&sample).unwrap(), b"isolated data");

        let recovered = crate::recovery::recover_to_dir(
            &paths.file_root,
            &tmp.join("recovered"),
            None,
            true,
            false,
        )
        .unwrap();
        assert_eq!(recovered.recovered, 1);

        let (ef, _) = mgr.export_box("TestBox", &tmp.join("export")).unwrap();
        assert_eq!(ef, 1);
        let (ok_count, failed) = BoxManager::verify_export(&tmp.join("export")).unwrap();
        assert_eq!(ok_count, 2); // box.ini + hello.txt
        assert!(failed.is_empty());

        mgr.delete_box("TestBox", true).unwrap();
        assert!(!paths.file_root.exists());
        let _ = fs::remove_dir_all(&tmp);
    }
}
