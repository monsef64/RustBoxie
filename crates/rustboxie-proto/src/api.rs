//! Driver API (`API_*`), Service API (`SVC_*`), IOCTL codes, and `UNICODE_STRING64`.

pub const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;
pub const METHOD_BUFFERED: u32 = 0;
pub const METHOD_NEITHER: u32 = 3;
pub const FILE_ANY_ACCESS: u32 = 0;

#[inline]
pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

/// Primary Sandboxie driver API IOCTL (`METHOD_NEITHER`).
pub const API_SBIEDRV_CTLCODE: u32 =
    ctl_code(FILE_DEVICE_UNKNOWN, 0x801, METHOD_NEITHER, FILE_ANY_ACCESS);

/// Kernel-mode `SeFilterToken` IOCTL (`METHOD_BUFFERED`).
pub const API_SBIEDRV_FILTERTOKEN_CTLCODE: u32 =
    ctl_code(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS);

/// Kernel-mode `SepFilterToken` IOCTL (`METHOD_BUFFERED`).
pub const API_SBIEDRV_PFILTERTOKEN_CTLCODE: u32 =
    ctl_code(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS);

/// Exact numeric codes from `core/drv/api_defs.h` (`enum` starting at `0x12340000`).
pub const API_FIRST: u32 = 0x1234_0000;
pub const API_GET_VERSION: u32 = API_FIRST + 1;
pub const API_GET_WORK_DEPRECATED: u32 = API_FIRST + 2;
pub const API_LOG_MESSAGE: u32 = API_FIRST + 3;
pub const API_GET_LICENSE_PRE_V3_48_DEPRECATED: u32 = API_FIRST + 4;
pub const API_SET_LICENSE_PRE_V3_48_DEPRECATED: u32 = API_FIRST + 5;
pub const API_START_PROCESS_PRE_V3_44_DEPRECATED: u32 = API_FIRST + 6;
pub const API_QUERY_PROCESS: u32 = API_FIRST + 7;
pub const API_QUERY_BOX_PATH: u32 = API_FIRST + 8;
pub const API_QUERY_PROCESS_PATH: u32 = API_FIRST + 9;
pub const API_QUERY_PATH_LIST: u32 = API_FIRST + 10;
pub const API_ENUM_PROCESSES: u32 = API_FIRST + 11;
pub const API_DISABLE_FORCE_PROCESS: u32 = API_FIRST + 12;
pub const API_HOOK_TRAMP_DEPRECATED: u32 = API_FIRST + 13;
pub const API_UNMOUNT_HIVES_DEPRECATED: u32 = API_FIRST + 14;
pub const API_QUERY_CONF: u32 = API_FIRST + 15;
pub const API_RELOAD_CONF: u32 = API_FIRST + 16;
pub const API_CREATE_DIR_OR_LINK: u32 = API_FIRST + 17;
pub const API_DUPLICATE_OBJECT: u32 = API_FIRST + 18;
pub const API_GET_INJECT_SAVE_AREA_DEPRECATED: u32 = API_FIRST + 19;
pub const API_RENAME_FILE: u32 = API_FIRST + 20;
pub const API_SET_USER_NAME: u32 = API_FIRST + 21;
pub const API_INIT_GUI: u32 = API_FIRST + 22;
pub const API_UNLOAD_DRIVER: u32 = API_FIRST + 23;
pub const API_GET_SET_DEVICE_MAP_DEPRECATED: u32 = API_FIRST + 24;
pub const API_SESSION_SET_LEADER_DEPRECATED: u32 = API_FIRST + 25;
pub const API_GLOBAL_FORCE_PROCESS_DEPRECATED: u32 = API_FIRST + 26;
pub const API_MONITOR_CONTROL: u32 = API_FIRST + 27;
pub const API_MONITOR_PUT_DEPRECATED: u32 = API_FIRST + 28;
pub const API_MONITOR_GET_DEPRECATED: u32 = API_FIRST + 29;
pub const API_GET_UNMOUNT_HIVE: u32 = API_FIRST + 30;
pub const API_GET_FILE_NAME: u32 = API_FIRST + 31;
pub const API_REFRESH_FILE_PATH_LIST: u32 = API_FIRST + 32;
pub const API_SET_LSA_AUTH_PKG: u32 = API_FIRST + 33;
pub const API_OPEN_FILE: u32 = API_FIRST + 34;
pub const API_SESSION_CHECK_LEADER_DEPRECATED: u32 = API_FIRST + 35;
pub const API_START_PROCESS: u32 = API_FIRST + 36;
pub const API_CHECK_INTERNET_ACCESS: u32 = API_FIRST + 37;
pub const API_GET_HOME_PATH: u32 = API_FIRST + 38;
pub const API_GET_BLOCKED_DLL: u32 = API_FIRST + 39;
pub const API_QUERY_LICENSE: u32 = API_FIRST + 40;
pub const API_ACTIVATE_LICENSE_DEPRECATED: u32 = API_FIRST + 41;
pub const API_OPEN_DEVICE_MAP: u32 = API_FIRST + 42;
pub const API_OPEN_PROCESS: u32 = API_FIRST + 43;
pub const API_QUERY_PROCESS_INFO: u32 = API_FIRST + 44;
pub const API_IS_BOX_ENABLED: u32 = API_FIRST + 45;
pub const API_SESSION_LEADER: u32 = API_FIRST + 46;
pub const API_QUERY_SYMBOLIC_LINK: u32 = API_FIRST + 47;
pub const API_OPEN_KEY: u32 = API_FIRST + 48;
pub const API_SET_LOW_LABEL_KEY: u32 = API_FIRST + 49;
pub const API_OVERRIDE_PROCESS_TOKEN_DEPRECATED: u32 = API_FIRST + 50;
pub const API_SET_SERVICE_PORT: u32 = API_FIRST + 51;
pub const API_INJECT_COMPLETE: u32 = API_FIRST + 52;
pub const API_QUERY_SYSCALLS: u32 = API_FIRST + 53;
pub const API_INVOKE_SYSCALL: u32 = API_FIRST + 54;
pub const API_GUI_CLIPBOARD: u32 = API_FIRST + 55;
pub const API_ALLOW_SPOOLER_PRINT_TO_FILE_DEPRECATED: u32 = API_FIRST + 56;
pub const API_RELOAD_CONF2: u32 = API_FIRST + 57;
pub const API_MONITOR_PUT2: u32 = API_FIRST + 58;
pub const API_GET_SPOOLER_PORT_DEPRECATED: u32 = API_FIRST + 59;
pub const API_GET_WPAD_PORT_DEPRECATED: u32 = API_FIRST + 60;
pub const API_SET_GAME_CONFIG_STORE_PORT_DEPRECATED: u32 = API_FIRST + 61;
pub const API_SET_SMART_CARD_PORT_DEPRECATED: u32 = API_FIRST + 62;
pub const API_MONITOR_GET_EX: u32 = API_FIRST + 63;
pub const API_GET_MESSAGE: u32 = API_FIRST + 64;
pub const API_PROCESS_EXEMPTION_CONTROL: u32 = API_FIRST + 65;
pub const API_GET_DYNAMIC_PORT_FROM_PID: u32 = API_FIRST + 66;
pub const API_OPEN_DYNAMIC_PORT: u32 = API_FIRST + 67;
pub const API_QUERY_DRIVER_INFO: u32 = API_FIRST + 68;
pub const API_FILTER_TOKEN: u32 = API_FIRST + 69;
pub const API_SET_SECURE_PARAM: u32 = API_FIRST + 70;
pub const API_GET_SECURE_PARAM: u32 = API_FIRST + 71;
pub const API_MONITOR_GET2: u32 = API_FIRST + 72;
pub const API_PROTECT_ROOT: u32 = API_FIRST + 73;
pub const API_UNPROTECT_ROOT: u32 = API_FIRST + 74;
pub const API_KILL_PROCESS: u32 = API_FIRST + 75;
pub const API_FORCE_CHILDREN: u32 = API_FIRST + 76;
pub const API_MONITOR_PUT_EX: u32 = API_FIRST + 77;
pub const API_UPDATE_CONF: u32 = API_FIRST + 78;
pub const API_VERIFY: u32 = API_FIRST + 79;
pub const API_LAST: u32 = API_FIRST + 80;

/// Driver-to-service callback codes (`core/drv/api_defs.h`).
pub const SVC_FIRST: u32 = 0x2345_0000;
pub const SVC_LOOKUP_SID: u32 = SVC_FIRST + 1;
pub const SVC_INJECT_PROCESS: u32 = SVC_FIRST + 2;
pub const SVC_CANCEL_PROCESS: u32 = SVC_FIRST + 3;
pub const SVC_UNMOUNT_HIVE: u32 = SVC_FIRST + 4;
pub const SVC_LOG_MESSAGE: u32 = SVC_FIRST + 5;
pub const SVC_CONFIG_UPDATED: u32 = SVC_FIRST + 6;
pub const SVC_MOUNTED_HIVE: u32 = SVC_FIRST + 7;
pub const SVC_LAST: u32 = SVC_FIRST + 8;

/// ABI-compatible 64-bit `UNICODE_STRING64` (`common/win32_ntddk.h`).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub struct UnicodeString64 {
    pub length: u16,
    pub maximum_length: u16,
    pub _pad: u32,
    pub buffer: u64,
}

impl UnicodeString64 {
    #[inline]
    pub fn from_utf16_slice(buf: &[u16], len_bytes: u16) -> Self {
        Self {
            length: len_bytes,
            maximum_length: (buf.len().min(u16::MAX as usize / 2) * 2) as u16,
            _pad: 0,
            buffer: buf.as_ptr() as u64,
        }
    }

    #[inline]
    pub fn for_output(buf: &mut [u16]) -> Self {
        Self {
            length: 0,
            maximum_length: (buf.len().min(u16::MAX as usize / 2) * 2) as u16,
            _pad: 0,
            buffer: buf.as_mut_ptr() as u64,
        }
    }
}

/// Human-readable name for a driver API code.
pub fn api_code_name(code: u32) -> &'static str {
    match code {
        API_GET_VERSION => "API_GET_VERSION",
        API_LOG_MESSAGE => "API_LOG_MESSAGE",
        API_QUERY_PROCESS => "API_QUERY_PROCESS",
        API_QUERY_BOX_PATH => "API_QUERY_BOX_PATH",
        API_QUERY_PROCESS_PATH => "API_QUERY_PROCESS_PATH",
        API_QUERY_PATH_LIST => "API_QUERY_PATH_LIST",
        API_ENUM_PROCESSES => "API_ENUM_PROCESSES",
        API_DISABLE_FORCE_PROCESS => "API_DISABLE_FORCE_PROCESS",
        API_QUERY_CONF => "API_QUERY_CONF",
        API_RELOAD_CONF => "API_RELOAD_CONF",
        API_UNLOAD_DRIVER => "API_UNLOAD_DRIVER",
        API_MONITOR_CONTROL => "API_MONITOR_CONTROL",
        API_GET_HOME_PATH => "API_GET_HOME_PATH",
        API_QUERY_PROCESS_INFO => "API_QUERY_PROCESS_INFO",
        API_IS_BOX_ENABLED => "API_IS_BOX_ENABLED",
        API_GET_MESSAGE => "API_GET_MESSAGE",
        API_MONITOR_GET2 => "API_MONITOR_GET2",
        API_MONITOR_GET_EX => "API_MONITOR_GET_EX",
        API_KILL_PROCESS => "API_KILL_PROCESS",
        API_FORCE_CHILDREN => "API_FORCE_CHILDREN",
        API_UPDATE_CONF => "API_UPDATE_CONF",
        API_VERIFY => "API_VERIFY",
        _ => "API_UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn ioctl_codes_match_wdk_formula() {
        assert_eq!(API_SBIEDRV_CTLCODE, 0x0022_2007);
        assert_eq!(API_SBIEDRV_FILTERTOKEN_CTLCODE, 0x0022_2008);
        assert_eq!(API_SBIEDRV_PFILTERTOKEN_CTLCODE, 0x0022_200C);
    }

    #[test]
    fn api_codes_match_upstream_enum() {
        assert_eq!(API_GET_VERSION, 0x1234_0001);
        assert_eq!(API_ENUM_PROCESSES, 0x1234_000B);
        assert_eq!(API_QUERY_CONF, 0x1234_000F);
        assert_eq!(API_RELOAD_CONF, 0x1234_0010);
        assert_eq!(API_UNLOAD_DRIVER, 0x1234_0017);
        assert_eq!(API_START_PROCESS, 0x1234_0024);
        assert_eq!(API_KILL_PROCESS, 0x1234_004B);
        assert_eq!(API_VERIFY, 0x1234_004F);
    }

    #[test]
    fn unicode_string64_abi_layout() {
        assert_eq!(size_of::<UnicodeString64>(), 16);
        assert_eq!(align_of::<UnicodeString64>(), 8);
        assert_eq!(offset_of!(UnicodeString64, length), 0);
        assert_eq!(offset_of!(UnicodeString64, maximum_length), 2);
        assert_eq!(offset_of!(UnicodeString64, buffer), 8);
    }
}
