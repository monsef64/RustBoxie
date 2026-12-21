//! Version, naming, and global limit constants for RustBoxie.
//!
//! RustBoxie defaults are intentionally isolated from Sandboxie so both products
//! can coexist side-by-side without colliding on config files, sandbox roots,
//! registry hives, IPC namespaces, pipes, window markers, or uninstall keys.
//! Legacy `SBIE_*` / `API_DEVICE_NAME` constants are retained exclusively for
//! opt-in interoperability with an already-installed `SbieDrv.sys`.

pub const VERSION_MAJOR: u16 = 5;
pub const VERSION_MINOR: u16 = 74;
pub const VERSION_REV: u16 = 2;
pub const VERSION_UPD: u16 = 0;

pub const SBIE_VERSION_STR: &str = "5.74.2";
pub const SBIE_ABI_VERSION: u32 = 0x0005_7230;

pub const RUSTBOXIE_VERSION: &str = env!("CARGO_PKG_VERSION");

// ── RustBoxie native identities (zero collision with Sandboxie) ───────────────
pub const RUSTBOXIE_APP_NAME: &str = "RustBoxie";
pub const RUSTBOXIE_PUBLISHER: &str = "RustBoxie Project";
pub const RUSTBOXIE_INI_FILE: &str = "RustBoxie.ini";
pub const RUSTBOXIE_INSTALL_DIR_NAME: &str = "RustBoxie";
pub const RUSTBOXIE_DEFAULT_FILE_ROOT: &str = r"%SystemDrive%\RustBoxie\%USER%\%SANDBOX%";
pub const RUSTBOXIE_DEFAULT_KEY_ROOT: &str = r"\REGISTRY\USER\RustBoxie_%USER%_%SANDBOX%";
pub const RUSTBOXIE_DEFAULT_IPC_ROOT: &str = r"\RustBoxie\%USER%\%SANDBOX%\Session_%SESSION%";
pub const RUSTBOXIE_DRV_DEVICE_NAME: &str = r"\Device\RustBoxieDriverApi";
pub const RUSTBOXIE_SVC_PIPE_NAME: &str = r"\\.\pipe\RustBoxieSvc";
pub const RUSTBOXIE_UNINSTALL_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RustBoxie";
pub const RUSTBOXIE_TITLE_SUFFIX: &str = " [RB]";

/// Kernel pool tag used by SbieDrv (`'xobs'`).
pub const POOL_TAG: u32 = u32::from_le_bytes(*b"xobs");

// ── Opt-in legacy Sandboxie interop constants (`rustboxie driver ...`) ────────
pub const SANDBOXIE_NAME: &str = "Sandboxie";
pub const SBIE_PREFIX: &str = "SBIE";
pub const SBIE_INI_FILE: &str = "Sandboxie.ini";
pub const SBIEDRV_NAME: &str = "SbieDrv";
pub const SBIEDRV_SYS: &str = "SbieDrv.sys";
pub const SBIESVC_NAME: &str = "SbieSvc";
pub const SBIESVC_EXE: &str = "SbieSvc.exe";
pub const START_EXE: &str = "Start.exe";
pub const SBIEINI_EXE: &str = "SbieIni.exe";

/// NT device path exposed by legacy `SbieDrv.sys` (opt-in interop only).
pub const API_DEVICE_NAME: &str = r"\Device\SandboxieDriverApi";

/// Win32-accessible NT LPC/ALPC port exposed by legacy `SbieSvc.exe` (opt-in interop only).
pub const SBIE_SVC_PORT_NAME: &str = r"\RPC Control\SbieSvcPort";

/// Legacy window-title suffix constant (use `RUSTBOXIE_TITLE_SUFFIX` for RustBoxie windows).
pub const TITLE_SUFFIX: &str = RUSTBOXIE_TITLE_SUFFIX;

/// Maximum box name buffer length in UTF-16 code units (including NUL terminator).
/// Matches `BOXNAME_COUNT = (38 + 2)`.
pub const BOXNAME_COUNT: usize = 40;
/// Maximum usable characters in a box name.
pub const BOXNAME_MAX_LEN: usize = BOXNAME_COUNT - 2;

/// Maximum configuration line length in characters.
pub const CONF_LINE_LEN: usize = 2000;
/// Maximum configuration line count.
pub const CONF_MAX_LINES: usize = 100_000;

/// Maximum PIDs returned by `API_ENUM_PROCESSES`.
pub const API_MAX_PIDS: usize = 512;
/// Maximum arguments passed in the `ULONG64[8]` driver IOCTL array.
pub const API_NUM_ARGS: usize = 8;
/// Maximum driver log message length in UTF-16 code units.
pub const API_LOG_MESSAGE_MAX_LEN: usize = 800;
/// Maximum pipe packet payload length (`PIPE_MAX_DATA_LEN`).
pub const PIPE_MAX_DATA_LEN: usize = 0x00FF_FFFF;

/// Configuration update action codes (`common/defines.h`).
pub const CONF_UPDATE_VALUE: u32 = 1;
pub const CONF_APPEND_VALUE: u32 = 2;
pub const CONF_REMOVE_VALUE: u32 = 4;
pub const CONF_REMOVE_SECTION: u32 = 5;
pub const CONF_UPDATE_TEMPLATES: u32 = 6;
