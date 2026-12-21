//! Configuration, monitor, duplication, and process flags (`core/drv/api_flags.h`).

// Configuration query flags
pub const CONF_INDEX_MASK: u32 = 0x00FF_FFFF;
pub const CONF_FLAG_MASK: u32 = 0xFF00_0000;
pub const CONF_FLAG_DEBUG: u32 = 0x0800_0000;
pub const CONF_GET_PROPERTY: u32 = 0x0100_0000;
pub const CONF_JUST_EXPAND: u32 = 0x8000_0000;
pub const CONF_GET_NO_GLOBAL: u32 = 0x4000_0000;
pub const CONF_GET_NO_EXPAND: u32 = 0x2000_0000;
pub const CONF_GET_NO_TEMPLS: u32 = 0x1000_0000;

// Duplicate object flags
pub const DUPLICATE_CLOSE_SOURCE: u32 = 0x0000_0001;
pub const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;
pub const DUPLICATE_SAME_ATTRIBUTES: u32 = 0x0000_0004;
pub const DUPLICATE_INHERIT: u32 = 0x0004_0000;
pub const DUPLICATE_INTO_OTHER: u32 = 0x0008_0000;

// Monitor event types
pub const MONITOR_SYSCALL: u32 = 0x0000_0001;
pub const MONITOR_PIPE: u32 = 0x0000_0002;
pub const MONITOR_IPC: u32 = 0x0000_0003;
pub const MONITOR_WINCLASS: u32 = 0x0000_0004;
pub const MONITOR_DRIVE: u32 = 0x0000_0005;
pub const MONITOR_COMCLASS: u32 = 0x0000_0006;
pub const MONITOR_RTCLASS: u32 = 0x0000_0007;
pub const MONITOR_IGNORE: u32 = 0x0000_0008;
pub const MONITOR_IMAGE: u32 = 0x0000_0009;
pub const MONITOR_FILE: u32 = 0x0000_000A;
pub const MONITOR_KEY: u32 = 0x0000_000B;
pub const MONITOR_OTHER: u32 = 0x0000_000C;
pub const MONITOR_NETFW: u32 = 0x0000_000D;
pub const MONITOR_SCM: u32 = 0x0000_000E;
pub const MONITOR_APICALL: u32 = 0x0000_000F;
pub const MONITOR_RPC: u32 = 0x0000_0010;
pub const MONITOR_DNS: u32 = 0x0000_0011;
pub const MONITOR_HOOK: u32 = 0x0000_0012;
pub const MONITOR_TYPE_MASK: u32 = 0x0000_00FF;

pub const MONITOR_OPEN: u32 = 0x0001_0000;
pub const MONITOR_DENY: u32 = 0x0002_0000;
pub const MONITOR_DISPOSITION_MASK: u32 = 0x000F_0000;

pub const MONITOR_ALLOWED: u32 = 0x0010_0000;
pub const MONITOR_DENIED: u32 = 0x0020_0000;
pub const MONITOR_SUCCESS: u32 = 0x0040_0000;
pub const MONITOR_FAILURE: u32 = 0x0080_0000;
pub const MONITOR_RESULT_MASK: u32 = 0x00F0_0000;

pub const MONITOR_TRACE: u32 = 0x4000_0000;
pub const MONITOR_USER: u32 = 0x8000_0000;

// Special disable force marker
pub const DISABLE_JUST_THIS_PROCESS: u32 = 0x0123_ABC0;

// Sandboxed process flags (`SBIE_FLAG_*`)
pub const SBIE_FLAG_VALID_PROCESS: u32 = 0x0000_0001;
pub const SBIE_FLAG_FORCED_PROCESS: u32 = 0x0000_0002;
pub const SBIE_FLAG_PROCESS_IS_START_EXE: u32 = 0x0000_0008;
pub const SBIE_FLAG_PARENT_WAS_START_EXE: u32 = 0x0000_0010;
pub const SBIE_FLAG_IMAGE_FROM_SBIE_DIR: u32 = 0x0000_0020;
pub const SBIE_FLAG_IMAGE_FROM_SANDBOX: u32 = 0x0000_0040;
pub const SBIE_FLAG_DROP_RIGHTS: u32 = 0x0000_0080;
pub const SBIE_FLAG_RIGHTS_DROPPED: u32 = 0x0000_0100;
pub const SBIE_FLAG_FAKE_ADMIN: u32 = 0x0000_0200;
pub const SBIE_FLAG_OPEN_ALL_WIN_CLASS: u32 = 0x0000_2000;
pub const SBIE_FLAG_WIN32K_HOOKABLE: u32 = 0x0000_8000;
pub const SBIE_FLAG_PROCESS_IN_APP_PKG: u32 = 0x0080_0000;
pub const SBIE_FLAG_APP_COMPARTMENT: u32 = 0x0100_0000;
pub const SBIE_FLAG_PRIVACY_MODE: u32 = 0x0200_0000;

/// Format a monitor event type code as a compact label.
pub fn monitor_type_name(flag: u32) -> &'static str {
    match flag & MONITOR_TYPE_MASK {
        MONITOR_SYSCALL => "SYSCALL",
        MONITOR_PIPE => "PIPE",
        MONITOR_IPC => "IPC",
        MONITOR_WINCLASS => "WINCLASS",
        MONITOR_DRIVE => "DRIVE",
        MONITOR_COMCLASS => "COMCLASS",
        MONITOR_RTCLASS => "RTCLASS",
        MONITOR_IGNORE => "IGNORE",
        MONITOR_IMAGE => "IMAGE",
        MONITOR_FILE => "FILE",
        MONITOR_KEY => "KEY",
        MONITOR_OTHER => "OTHER",
        MONITOR_NETFW => "NETFW",
        MONITOR_SCM => "SCM",
        MONITOR_APICALL => "APICALL",
        MONITOR_RPC => "RPC",
        MONITOR_DNS => "DNS",
        MONITOR_HOOK => "HOOK",
        _ => "UNKNOWN",
    }
}
