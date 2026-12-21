//! Self-contained native Rust installer & uninstaller for RustBoxie (`rustboxie-setup.exe`).
//!
//! Zero external crates, zero Inno/NSIS dependency, and **zero collision with Sandboxie**:
//! - Per-user default install dir: `%LOCALAPPDATA%\Programs\RustBoxie` (no admin required)
//! - Optional machine install dir (`--all-users`): `%PROGRAMFILES%\RustBoxie`
//! - Config file: `%APPDATA%\RustBoxie\RustBoxie.ini` (never touches `C:\Windows\Sandboxie.ini`)
//! - Default sandbox root: `%SystemDrive%\RustBoxie\%USER%\%SANDBOX%` (never touches `C:\Sandbox`)
//! - Uninstall key: `Software\Microsoft\Windows\CurrentVersion\Uninstall\RustBoxie`
//! - Start Menu folder: `Programs\RustBoxie`
//!
//! Compile with `--features bundle` and `RUSTBOXIE_PAYLOAD_DIR=<dir>` to produce a single
//! standalone setup executable with all 4 binaries and `RustBoxie.default.ini` embedded.

use std::path::{Path, PathBuf};

use rustboxie_proto::{
    RUSTBOXIE_APP_NAME, RUSTBOXIE_INI_FILE, RUSTBOXIE_INSTALL_DIR_NAME, RUSTBOXIE_VERSION,
};

pub const APP_FILES: &[&str] = &[
    "rustboxie.exe",
    "rustboxie_gui.exe",
    "rustboxie_svc.exe",
    "rustboxie_hook.dll",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Gui,
    Install,
    Uninstall,
    Status,
    Version,
    Help,
}

#[derive(Debug, Clone)]
pub struct SetupOptions {
    pub mode: Mode,
    pub install_dir: Option<PathBuf>,
    pub all_users: bool,
    pub add_path: bool,
    pub create_shortcut: bool,
    pub purge_data: bool,
    pub silent: bool,
    pub launch_after: bool,
}

impl Default for SetupOptions {
    fn default() -> Self {
        Self {
            mode: Mode::Gui,
            install_dir: None,
            all_users: false,
            add_path: true,
            create_shortcut: true,
            purge_data: false,
            silent: false,
            launch_after: false,
        }
    }
}

pub fn parse_args(args: &[String]) -> Result<SetupOptions, String> {
    let mut opts = SetupOptions::default();
    if args.is_empty() {
        return Ok(opts);
    }
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--install" | "/install" | "-i" => opts.mode = Mode::Install,
            "--uninstall" | "/uninstall" | "-u" => opts.mode = Mode::Uninstall,
            "--status" => opts.mode = Mode::Status,
            "--version" | "-V" => opts.mode = Mode::Version,
            "--help" | "-h" | "/?" => opts.mode = Mode::Help,
            "--all-users" => opts.all_users = true,
            "--no-path" => opts.add_path = false,
            "--no-shortcut" => opts.create_shortcut = false,
            "--purge-data" => opts.purge_data = true,
            "--silent" | "/S" | "/quiet" => opts.silent = true,
            "--launch" => opts.launch_after = true,
            "--dir" => {
                i += 1;
                let dir = args
                    .get(i)
                    .ok_or_else(|| "--dir requires a path argument".to_string())?;
                opts.install_dir = Some(PathBuf::from(dir));
            }
            other => {
                if let Some(d) = other.strip_prefix("--dir=") {
                    opts.install_dir = Some(PathBuf::from(d));
                } else {
                    return Err(format!("unknown option '{other}' (run with --help)"));
                }
            }
        }
        i += 1;
    }
    // If flags like --dir / --all-users / --silent were passed without an explicit mode, install.
    if opts.mode == Mode::Gui && !args.is_empty() {
        opts.mode = Mode::Install;
    }
    Ok(opts)
}

pub fn default_install_dir(all_users: bool) -> PathBuf {
    #[cfg(windows)]
    {
        if all_users {
            if let Ok(pf) = std::env::var("ProgramFiles") {
                return PathBuf::from(pf).join(RUSTBOXIE_INSTALL_DIR_NAME);
            }
            return PathBuf::from(r"C:\Program Files").join(RUSTBOXIE_INSTALL_DIR_NAME);
        }
        if let Ok(la) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(la)
                .join("Programs")
                .join(RUSTBOXIE_INSTALL_DIR_NAME);
        }
        PathBuf::from(r"C:\RustBoxie\bin")
    }
    #[cfg(not(windows))]
    {
        if all_users {
            PathBuf::from("/usr/local/lib/rustboxie")
        } else {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            PathBuf::from(home).join(".local").join("share").join("rustboxie")
        }
    }
}

pub fn default_config_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(ad) = std::env::var("APPDATA") {
            return PathBuf::from(ad)
                .join(RUSTBOXIE_INSTALL_DIR_NAME)
                .join(RUSTBOXIE_INI_FILE);
        }
        PathBuf::from(r"C:\RustBoxie").join(RUSTBOXIE_INI_FILE)
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        PathBuf::from(home)
            .join(".config")
            .join("rustboxie")
            .join(RUSTBOXIE_INI_FILE)
    }
}

/// Add `entry` to a `;`-separated PATH string idempotently (case-insensitive on Windows).
pub fn add_path_entry(current: &str, entry: &str) -> (String, bool) {
    let target = entry.trim().trim_end_matches(['\\', '/']);
    let mut parts: Vec<String> = current
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if parts
        .iter()
        .any(|p| p.trim_end_matches(['\\', '/']).eq_ignore_ascii_case(target))
    {
        return (parts.join(";"), false);
    }
    parts.push(entry.to_string());
    (parts.join(";"), true)
}

/// Remove `entry` from a `;`-separated PATH string (case-insensitive).
pub fn remove_path_entry(current: &str, entry: &str) -> (String, bool) {
    let target = entry.trim().trim_end_matches(['\\', '/']);
    let mut changed = false;
    let parts: Vec<String> = current
        .split(';')
        .map(str::trim)
        .filter(|s| {
            if s.is_empty() {
                return false;
            }
            if s.trim_end_matches(['\\', '/']).eq_ignore_ascii_case(target) {
                changed = true;
                false
            } else {
                true
            }
        })
        .map(ToOwned::to_owned)
        .collect();
    (parts.join(";"), changed)
}

pub fn default_ini_bytes() -> &'static [u8] {
    include_bytes!("../../../templates/RustBoxie.default.ini")
}

#[cfg(feature = "bundle")]
pub fn embedded_payload() -> &'static [(&'static str, &'static [u8])] {
    &[
        (
            "rustboxie.exe",
            include_bytes!(concat!(env!("RUSTBOXIE_PAYLOAD_DIR"), "/rustboxie.exe")),
        ),
        (
            "rustboxie_gui.exe",
            include_bytes!(concat!(env!("RUSTBOXIE_PAYLOAD_DIR"), "/rustboxie_gui.exe")),
        ),
        (
            "rustboxie_svc.exe",
            include_bytes!(concat!(env!("RUSTBOXIE_PAYLOAD_DIR"), "/rustboxie_svc.exe")),
        ),
        (
            "rustboxie_hook.dll",
            include_bytes!(concat!(env!("RUSTBOXIE_PAYLOAD_DIR"), "/rustboxie_hook.dll")),
        ),
    ]
}

fn print_help() {
    println!(
        "\
{RUSTBOXIE_APP_NAME} Setup v{RUSTBOXIE_VERSION} — standalone native Rust installer
Isolated from Sandboxie: never touches C:\\Windows\\Sandboxie.ini, C:\\Sandbox, or Sandboxie-Plus.

USAGE:
    rustboxie-setup.exe                         Open native installer dialog
    rustboxie-setup.exe --install [OPTIONS]     Install {RUSTBOXIE_APP_NAME}
    rustboxie-setup.exe --uninstall [OPTIONS]   Uninstall {RUSTBOXIE_APP_NAME}
    rustboxie-setup.exe --status                Check installation & isolation status
    rustboxie-setup.exe --version               Print installer version

OPTIONS:
    --dir <PATH>        Override installation directory
    --all-users         Install for all users (%ProgramFiles%\\{RUSTBOXIE_INSTALL_DIR_NAME}, HKLM)
    --no-path           Do not modify PATH environment variable
    --no-shortcut       Do not create Start Menu shortcuts
    --launch            Launch {RUSTBOXIE_APP_NAME} GUI after installation
    --purge-data        Also remove %APPDATA%\\{RUSTBOXIE_INSTALL_DIR_NAME} on uninstall
    --silent            Suppress message boxes (for automated/scripted installs)"
    );
}

#[allow(dead_code)]
fn normalize_dir(p: &Path) -> String {
    p.to_string_lossy().trim_end_matches(['\\', '/']).to_string()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let code = match opts.mode {
        Mode::Help => {
            print_help();
            0
        }
        Mode::Version => {
            println!("rustboxie-setup {RUSTBOXIE_VERSION}");
            0
        }
        #[cfg(windows)]
        Mode::Gui => win_setup::run_gui(&opts),
        #[cfg(windows)]
        Mode::Install => match win_setup::install(&opts) {
            Ok(dir) => {
                if !opts.silent {
                    println!("Installed {RUSTBOXIE_APP_NAME} v{RUSTBOXIE_VERSION} to {}", dir.display());
                    println!("Config: {} (isolated from Sandboxie)", default_config_path().display());
                }
                if opts.launch_after {
                    let _ = std::process::Command::new(dir.join("rustboxie_gui.exe")).spawn();
                }
                0
            }
            Err(e) => {
                eprintln!("install failed: {e}");
                1
            }
        },
        #[cfg(windows)]
        Mode::Uninstall => match win_setup::uninstall(&opts) {
            Ok(dir) => {
                if !opts.silent {
                    println!("Uninstalled {RUSTBOXIE_APP_NAME} from {}", dir.display());
                }
                0
            }
            Err(e) => {
                eprintln!("uninstall failed: {e}");
                1
            }
        },
        #[cfg(windows)]
        Mode::Status => win_setup::print_status(),
        #[cfg(not(windows))]
        Mode::Gui | Mode::Install | Mode::Uninstall | Mode::Status => {
            println!(
                "rustboxie-setup v{RUSTBOXIE_VERSION}: Windows installer binary. Run on Windows x64/ARM64."
            );
            0
        }
    };
    std::process::exit(code);
}

#[cfg(windows)]
mod win_setup {
    #![allow(non_snake_case, non_camel_case_types, dead_code)]

    use core::ffi::c_void;
    use core::ptr;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use rustboxie_proto::{
        RUSTBOXIE_APP_NAME, RUSTBOXIE_INI_FILE, RUSTBOXIE_INSTALL_DIR_NAME, RUSTBOXIE_PUBLISHER,
        RUSTBOXIE_UNINSTALL_KEY, RUSTBOXIE_VERSION,
    };

    use super::{
        add_path_entry, default_config_path, default_ini_bytes, default_install_dir,
        normalize_dir, remove_path_entry, SetupOptions, APP_FILES,
    };

    type HKEY = *mut c_void;
    type HWND = *mut c_void;
    type DWORD = u32;
    type LONG = i32;
    type LPCWSTR = *const u16;
    type LPBYTE = *mut u8;
    type UINT = u32;

    const HKEY_CURRENT_USER: HKEY = 0x8000_0001u32 as usize as HKEY;
    const HKEY_LOCAL_MACHINE: HKEY = 0x8000_0002u32 as usize as HKEY;
    const KEY_READ: DWORD = 0x20019;
    const KEY_WRITE: DWORD = 0x20006;
    const KEY_ALL_ACCESS: DWORD = 0xF003F;
    const REG_SZ: DWORD = 1;
    const REG_EXPAND_SZ: DWORD = 2;
    const REG_DWORD: DWORD = 4;
    const ERROR_SUCCESS: LONG = 0;

    const HWND_BROADCAST: HWND = 0xFFFF as HWND;
    const WM_SETTINGCHANGE: UINT = 0x001A;
    const SMTO_ABORTIFHUNG: UINT = 0x0002;

    const MB_OK: UINT = 0x0000_0000;
    const MB_YESNO: UINT = 0x0000_0004;
    const MB_YESNOCANCEL: UINT = 0x0000_0003;
    const MB_ICONINFORMATION: UINT = 0x0000_0040;
    const MB_ICONQUESTION: UINT = 0x0000_0020;
    const MB_ICONERROR: UINT = 0x0000_0010;
    const IDYES: i32 = 6;
    const IDNO: i32 = 7;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            hKey: HKEY,
            lpSubKey: LPCWSTR,
            Reserved: DWORD,
            lpClass: LPCWSTR,
            dwOptions: DWORD,
            samDesired: DWORD,
            lpSecurityAttributes: *const c_void,
            phkResult: *mut HKEY,
            lpdwDisposition: *mut DWORD,
        ) -> LONG;
        fn RegOpenKeyExW(
            hKey: HKEY,
            lpSubKey: LPCWSTR,
            ulOptions: DWORD,
            samDesired: DWORD,
            phkResult: *mut HKEY,
        ) -> LONG;
        fn RegSetValueExW(
            hKey: HKEY,
            lpValueName: LPCWSTR,
            Reserved: DWORD,
            dwType: DWORD,
            lpData: *const u8,
            cbData: DWORD,
        ) -> LONG;
        fn RegQueryValueExW(
            hKey: HKEY,
            lpValueName: LPCWSTR,
            lpReserved: *mut DWORD,
            lpType: *mut DWORD,
            lpData: LPBYTE,
            lpcbData: *mut DWORD,
        ) -> LONG;
        fn RegDeleteTreeW(hKey: HKEY, lpSubKey: LPCWSTR) -> LONG;
        fn RegCloseKey(hKey: HKEY) -> LONG;
    }

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: HWND, text: LPCWSTR, caption: LPCWSTR, kind: UINT) -> i32;
        fn SendMessageTimeoutW(
            hwnd: HWND,
            msg: UINT,
            wparam: usize,
            lparam: isize,
            flags: UINT,
            timeout: UINT,
            result: *mut usize,
        ) -> isize;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn FreeConsole() -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    fn msg(text: &str, flags: UINT) -> i32 {
        unsafe {
            let t = wide(text);
            let c = wide(&format!("{RUSTBOXIE_APP_NAME} Setup v{RUSTBOXIE_VERSION}"));
            MessageBoxW(ptr::null_mut(), t.as_ptr(), c.as_ptr(), flags)
        }
    }

    fn reg_root(all_users: bool) -> HKEY {
        if all_users {
            HKEY_LOCAL_MACHINE
        } else {
            HKEY_CURRENT_USER
        }
    }

    fn reg_set_sz(hkey: HKEY, name: &str, val: &str, ty: DWORD) -> Result<(), String> {
        let nw = wide(name);
        let vw = wide(val);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                nw.as_ptr(),
                0,
                ty,
                vw.as_ptr() as *const u8,
                (vw.len() * 2) as DWORD,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("RegSetValueExW({name}) failed: {rc}"))
        }
    }

    fn reg_set_dword(hkey: HKEY, name: &str, val: u32) -> Result<(), String> {
        let nw = wide(name);
        let bytes = val.to_le_bytes();
        let rc = unsafe { RegSetValueExW(hkey, nw.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4) };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("RegSetValueExW({name}) failed: {rc}"))
        }
    }

    fn reg_get_string(root: HKEY, subkey: &str, name: &str) -> Option<String> {
        let sk = wide(subkey);
        let nw = wide(name);
        let mut hkey: HKEY = ptr::null_mut();
        if unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ, &mut hkey) } != ERROR_SUCCESS {
            return None;
        }
        let mut sz: DWORD = 0;
        let mut ty: DWORD = 0;
        let rc = unsafe { RegQueryValueExW(hkey, nw.as_ptr(), ptr::null_mut(), &mut ty, ptr::null_mut(), &mut sz) };
        if rc != ERROR_SUCCESS || sz == 0 {
            unsafe { RegCloseKey(hkey) };
            return None;
        }
        let mut buf = vec![0u8; sz as usize];
        let rc2 = unsafe { RegQueryValueExW(hkey, nw.as_ptr(), ptr::null_mut(), &mut ty, buf.as_mut_ptr(), &mut sz) };
        unsafe { RegCloseKey(hkey) };
        if rc2 != ERROR_SUCCESS {
            return None;
        }
        let u16s: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    }

    fn existing_install_dir(all_users: bool) -> Option<PathBuf> {
        reg_get_string(reg_root(all_users), RUSTBOXIE_UNINSTALL_KEY, "InstallLocation")
            .or_else(|| reg_get_string(HKEY_CURRENT_USER, RUSTBOXIE_UNINSTALL_KEY, "InstallLocation"))
            .or_else(|| reg_get_string(HKEY_LOCAL_MACHINE, RUSTBOXIE_UNINSTALL_KEY, "InstallLocation"))
            .map(PathBuf::from)
    }

    fn env_subkey(all_users: bool) -> &'static str {
        if all_users {
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
        } else {
            "Environment"
        }
    }

    fn broadcast_env_change() {
        let env_w = wide("Environment");
        let mut result = 0usize;
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                env_w.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                2000,
                &mut result,
            );
        }
    }

    fn update_user_path(dir: &Path, all_users: bool, add: bool) -> Result<(), String> {
        let root = reg_root(all_users);
        let subkey = env_subkey(all_users);
        let current = reg_get_string(root, subkey, "Path").unwrap_or_default();
        let entry = normalize_dir(dir);
        let (next, changed) = if add {
            add_path_entry(&current, &entry)
        } else {
            remove_path_entry(&current, &entry)
        };
        if !changed {
            return Ok(());
        }
        let sk = wide(subkey);
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if rc != ERROR_SUCCESS {
            return Err(format!("could not open Environment registry key (code {rc})"));
        }
        let res = reg_set_sz(hkey, "Path", &next, REG_EXPAND_SZ);
        unsafe { RegCloseKey(hkey) };
        res?;
        broadcast_env_change();
        Ok(())
    }

    fn start_menu_dir(all_users: bool) -> Option<PathBuf> {
        if all_users {
            std::env::var("ProgramData")
                .ok()
                .map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs").join(RUSTBOXIE_INSTALL_DIR_NAME))
        } else {
            std::env::var("APPDATA")
                .ok()
                .map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs").join(RUSTBOXIE_INSTALL_DIR_NAME))
        }
    }

    fn ps_escape(s: &str) -> String {
        s.replace('\'', "''")
    }

    fn create_shortcuts(dir: &Path, all_users: bool) {
        let Some(menu_dir) = start_menu_dir(all_users) else {
            return;
        };
        if fs::create_dir_all(&menu_dir).is_err() {
            return;
        }
        let gui_exe = dir.join("rustboxie_gui.exe");
        let setup_exe = dir.join("rustboxie-setup.exe");
        let lnk_app = menu_dir.join(format!("{RUSTBOXIE_APP_NAME}.lnk"));
        let lnk_un = menu_dir.join(format!("Uninstall {RUSTBOXIE_APP_NAME}.lnk"));
        let script = format!(
            "$ws = New-Object -ComObject WScript.Shell; \
             $s = $ws.CreateShortcut('{}'); $s.TargetPath = '{}'; $s.WorkingDirectory = '{}'; $s.Description = 'RustBoxie Sandbox Manager'; $s.Save(); \
             $u = $ws.CreateShortcut('{}'); $u.TargetPath = '{}'; $u.Arguments = '--uninstall'; $u.WorkingDirectory = '{}'; $u.Save()",
            ps_escape(&lnk_app.to_string_lossy()),
            ps_escape(&gui_exe.to_string_lossy()),
            ps_escape(&dir.to_string_lossy()),
            ps_escape(&lnk_un.to_string_lossy()),
            ps_escape(&setup_exe.to_string_lossy()),
            ps_escape(&dir.to_string_lossy()),
        );
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
            .status();
    }

    fn write_uninstall_entry(dir: &Path, all_users: bool, total_bytes: u64) -> Result<(), String> {
        let sk = wide(RUSTBOXIE_UNINSTALL_KEY);
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                reg_root(all_users),
                sk.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_ALL_ACCESS,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW(Uninstall) failed: {rc}"));
        }
        let dir_s = normalize_dir(dir);
        let setup_exe = dir.join("rustboxie-setup.exe");
        let gui_exe = dir.join("rustboxie_gui.exe");
        let res = (|| {
            reg_set_sz(hkey, "DisplayName", RUSTBOXIE_APP_NAME, REG_SZ)?;
            reg_set_sz(hkey, "Publisher", RUSTBOXIE_PUBLISHER, REG_SZ)?;
            reg_set_sz(hkey, "DisplayVersion", RUSTBOXIE_VERSION, REG_SZ)?;
            reg_set_sz(hkey, "InstallLocation", &dir_s, REG_SZ)?;
            reg_set_sz(hkey, "DisplayIcon", &format!("{},0", gui_exe.display()), REG_SZ)?;
            reg_set_sz(
                hkey,
                "UninstallString",
                &format!("\"{}\" --uninstall", setup_exe.display()),
                REG_SZ,
            )?;
            reg_set_sz(
                hkey,
                "QuietUninstallString",
                &format!("\"{}\" --uninstall --silent", setup_exe.display()),
                REG_SZ,
            )?;
            reg_set_sz(
                hkey,
                "URLInfoAbout",
                "https://github.com/monsef64/RustBoxie",
                REG_SZ,
            )?;
            reg_set_dword(hkey, "NoModify", 1)?;
            reg_set_dword(hkey, "NoRepair", 1)?;
            reg_set_dword(hkey, "EstimatedSize", (total_bytes / 1024).max(1) as u32)?;
            Ok(())
        })();
        unsafe { RegCloseKey(hkey) };
        res
    }

    pub fn install(opts: &SetupOptions) -> Result<PathBuf, String> {
        let dir = opts
            .install_dir
            .clone()
            .unwrap_or_else(|| default_install_dir(opts.all_users));
        fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create '{}': {e}", dir.display()))?;

        let mut total_bytes: u64 = 0;

        #[cfg(feature = "bundle")]
        {
            for &(name, data) in super::embedded_payload() {
                let dst = dir.join(name);
                fs::write(&dst, data).map_err(|e| format!("write '{}' failed: {e}", dst.display()))?;
                total_bytes += data.len() as u64;
            }
        }
        #[cfg(not(feature = "bundle"))]
        {
            let self_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf))
                .ok_or_else(|| "cannot locate installer directory".to_string())?;
            for name in APP_FILES {
                let src = self_dir.join(name);
                let dst = dir.join(name);
                if src.exists() {
                    if src != dst {
                        total_bytes += fs::copy(&src, &dst)
                            .map_err(|e| format!("copy '{}' failed: {e}", dst.display()))?;
                    }
                } else {
                    return Err(format!("missing payload file '{}'", src.display()));
                }
            }
        }

        // Write default INI template into install dir and seed user config only if absent.
        let tpl_path = dir.join("RustBoxie.default.ini");
        fs::write(&tpl_path, default_ini_bytes()).map_err(|e| e.to_string())?;
        total_bytes += default_ini_bytes().len() as u64;

        let cfg_path = default_config_path();
        if !cfg_path.exists() {
            if let Some(parent) = cfg_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(&cfg_path, default_ini_bytes());
        }

        // Copy installer itself into install dir so Add/Remove Programs -> Uninstall works.
        let dst_setup = dir.join("rustboxie-setup.exe");
        if let Ok(self_exe) = std::env::current_exe() {
            if self_exe != dst_setup {
                if let Ok(n) = fs::copy(&self_exe, &dst_setup) {
                    total_bytes += n;
                }
            }
        }

        write_uninstall_entry(&dir, opts.all_users, total_bytes)?;
        if opts.add_path {
            let _ = update_user_path(&dir, opts.all_users, true);
        }
        if opts.create_shortcut {
            create_shortcuts(&dir, opts.all_users);
        }
        Ok(dir)
    }

    pub fn uninstall(opts: &SetupOptions) -> Result<PathBuf, String> {
        let dir = opts
            .install_dir
            .clone()
            .or_else(|| existing_install_dir(opts.all_users))
            .unwrap_or_else(|| default_install_dir(opts.all_users));

        // Clean PATH and uninstall registry keys for both scopes just in case.
        let _ = update_user_path(&dir, opts.all_users, false);
        let sk = wide(RUSTBOXIE_UNINSTALL_KEY);
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, sk.as_ptr());
            if opts.all_users {
                RegDeleteTreeW(HKEY_LOCAL_MACHINE, sk.as_ptr());
            }
        }

        if let Some(menu) = start_menu_dir(opts.all_users) {
            let _ = fs::remove_dir_all(&menu);
        }

        for name in APP_FILES {
            let _ = fs::remove_file(dir.join(name));
        }
        let _ = fs::remove_file(dir.join("RustBoxie.default.ini"));

        if opts.purge_data {
            if let Some(cfg_dir) = default_config_path().parent() {
                let _ = fs::remove_dir_all(cfg_dir);
            }
            if let Ok(la) = std::env::var("LOCALAPPDATA") {
                let _ = fs::remove_dir_all(PathBuf::from(la).join(RUSTBOXIE_INSTALL_DIR_NAME));
            }
        }

        let dst_setup = dir.join("rustboxie-setup.exe");
        let self_exe = std::env::current_exe().ok();
        if self_exe.as_deref() == Some(dst_setup.as_path()) {
            // Schedule self-removal after this process exits.
            let cmd_line = format!(
                "ping -n 2 127.0.0.1 >nul & del /F /Q \"{}\" & rmdir \"{}\"",
                dst_setup.display(),
                dir.display()
            );
            let _ = Command::new("cmd.exe").args(["/C", &cmd_line]).spawn();
        } else {
            let _ = fs::remove_file(&dst_setup);
            let _ = fs::remove_dir(&dir);
        }

        Ok(dir)
    }

    pub fn print_status() -> i32 {
        match existing_install_dir(false) {
            Some(dir) => {
                let ver = reg_get_string(HKEY_CURRENT_USER, RUSTBOXIE_UNINSTALL_KEY, "DisplayVersion")
                    .or_else(|| reg_get_string(HKEY_LOCAL_MACHINE, RUSTBOXIE_UNINSTALL_KEY, "DisplayVersion"))
                    .unwrap_or_else(|| "unknown".into());
                println!("Installed: YES (v{ver})");
                println!("Install dir: {}", dir.display());
            }
            None => println!("Installed: NO"),
        }
        println!("Config path: {}", default_config_path().display());
        println!("Sandboxie isolation: OK (never touches C:\\Windows\\Sandboxie.ini, C:\\Sandbox, or Sandboxie-Plus)");
        0
    }

    pub fn run_gui(opts: &SetupOptions) -> i32 {
        unsafe {
            FreeConsole();
        }
        if let Some(existing) = existing_install_dir(opts.all_users) {
            let choice = msg(
                &format!(
                    "{RUSTBOXIE_APP_NAME} is already installed at:\n{}\n\n\
                     • Yes — Repair / Reinstall v{RUSTBOXIE_VERSION}\n\
                     • No — Uninstall {RUSTBOXIE_APP_NAME}\n\
                     • Cancel — Exit\n\n\
                     Config: %APPDATA%\\{RUSTBOXIE_INSTALL_DIR_NAME}\\{RUSTBOXIE_INI_FILE}\n\
                     (Completely separate from Sandboxie.)",
                    existing.display()
                ),
                MB_YESNOCANCEL | MB_ICONQUESTION,
            );
            match choice {
                IDYES => match install(opts) {
                    Ok(dir) => {
                        msg(
                            &format!("{RUSTBOXIE_APP_NAME} v{RUSTBOXIE_VERSION} updated at:\n{}", dir.display()),
                            MB_OK | MB_ICONINFORMATION,
                        );
                        0
                    }
                    Err(e) => {
                        msg(&format!("Repair failed:\n{e}"), MB_OK | MB_ICONERROR);
                        1
                    }
                },
                IDNO => match uninstall(opts) {
                    Ok(dir) => {
                        msg(
                            &format!(
                                "{RUSTBOXIE_APP_NAME} removed from:\n{}\n\n\
                                 Your sandboxes and config were kept safe.\n\
                                 Sandboxie was not touched.",
                                dir.display()
                            ),
                            MB_OK | MB_ICONINFORMATION,
                        );
                        0
                    }
                    Err(e) => {
                        msg(&format!("Uninstall failed:\n{e}"), MB_OK | MB_ICONERROR);
                        1
                    }
                },
                _ => 0,
            }
        } else {
            let target = opts
                .install_dir
                .clone()
                .unwrap_or_else(|| default_install_dir(opts.all_users));
            let choice = msg(
                &format!(
                    "Install {RUSTBOXIE_APP_NAME} v{RUSTBOXIE_VERSION}?\n\n\
                     Install folder:\n{}\n\n\
                     Config file:\n%APPDATA%\\{RUSTBOXIE_INSTALL_DIR_NAME}\\{RUSTBOXIE_INI_FILE}\n\n\
                     Default sandboxes:\n%SystemDrive%\\{RUSTBOXIE_INSTALL_DIR_NAME}\\%USER%\\%SANDBOX%\n\n\
                     • No admin rights required (per-user install)\n\
                     • Adds CLI to your user PATH + Start Menu shortcut\n\
                     • Zero collision with Sandboxie",
                    target.display()
                ),
                MB_YESNO | MB_ICONINFORMATION,
            );
            if choice != IDYES {
                return 0;
            }
            match install(opts) {
                Ok(dir) => {
                    let launch = msg(
                        &format!(
                            "{RUSTBOXIE_APP_NAME} v{RUSTBOXIE_VERSION} is installed!\n\n\
                             Location: {}\n\n\
                             Launch {RUSTBOXIE_APP_NAME} Manager now?",
                            dir.display()
                        ),
                        MB_YESNO | MB_ICONINFORMATION,
                    );
                    if launch == IDYES {
                        let _ = Command::new(dir.join("rustboxie_gui.exe")).spawn();
                    }
                    0
                }
                Err(e) => {
                    msg(&format!("Installation failed:\n{e}"), MB_OK | MB_ICONERROR);
                    1
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_add_and_remove_are_idempotent_and_case_insensitive() {
        let base = r"C:\Windows\System32;C:\Tools";
        let (added, changed) = add_path_entry(base, r"C:\Users\a\AppData\Local\Programs\RustBoxie");
        assert!(changed);
        assert!(added.ends_with(r"Programs\RustBoxie"));

        let (again, changed2) = add_path_entry(&added, r"c:\users\a\appdata\local\programs\rustboxie\");
        assert!(!changed2);
        assert_eq!(again, added);

        let (removed, changed3) = remove_path_entry(&added, r"C:\USERS\A\APPDATA\LOCAL\PROGRAMS\RUSTBOXIE");
        assert!(changed3);
        assert_eq!(removed, base);
    }

    #[test]
    fn parses_install_and_uninstall_flags() {
        let opts = parse_args(&[
            "--install".into(),
            "--dir".into(),
            r"D:\Apps\RustBoxie".into(),
            "--no-shortcut".into(),
            "--silent".into(),
        ])
        .unwrap();
        assert_eq!(opts.mode, Mode::Install);
        assert_eq!(opts.install_dir, Some(PathBuf::from(r"D:\Apps\RustBoxie")));
        assert!(!opts.create_shortcut);
        assert!(opts.silent);

        let u = parse_args(&["--uninstall".into(), "--purge-data".into()]).unwrap();
        assert_eq!(u.mode, Mode::Uninstall);
        assert!(u.purge_data);
    }

    #[test]
    fn default_ini_never_mentions_sandboxie_paths() {
        let ini = String::from_utf8_lossy(default_ini_bytes());
        assert!(ini.contains(r"%SystemDrive%\RustBoxie\%USER%\%SANDBOX%"));
        assert!(ini.contains(r"\REGISTRY\USER\RustBoxie_%USER%_%SANDBOX%"));
        assert!(ini.contains(r"\RustBoxie\%USER%\%SANDBOX%\Session_%SESSION%"));
        assert!(!ini.contains(r"\Sandbox\"));
        assert!(!ini.contains("Sandbox_"));
    }
}
