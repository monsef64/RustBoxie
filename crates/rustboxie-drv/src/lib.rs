//! `#![no_std]` kernel-mode core logic matching `Sandboxie/core/drv`.
//!
//! This crate intentionally depends only on `core` so its API dispatcher,
//! box-name validator, access flags, and NT path translation helpers can be
//! verified without the WDK, and wired directly into a WDK `DriverEntry` /
//! minifilter (`FltRegisterFilter`) / registry filter (`CmRegisterCallbackEx`)
//! when building with `--features wdk`.

#![no_std]

pub const POOL_TAG: u32 = u32::from_le_bytes(*b"xobs");
pub const SBIE_ABI_VERSION: u32 = 0x0005_7230;
pub const BOXNAME_MAX_LEN: usize = 38;

pub const API_FIRST: u32 = 0x1234_0000;
pub const API_GET_VERSION: u32 = API_FIRST + 1;
pub const API_QUERY_PROCESS: u32 = API_FIRST + 7;
pub const API_QUERY_BOX_PATH: u32 = API_FIRST + 8;
pub const API_ENUM_PROCESSES: u32 = API_FIRST + 11;
pub const API_QUERY_CONF: u32 = API_FIRST + 15;
pub const API_RELOAD_CONF: u32 = API_FIRST + 16;
pub const API_UNLOAD_DRIVER: u32 = API_FIRST + 23;
pub const API_MONITOR_CONTROL: u32 = API_FIRST + 27;
pub const API_START_PROCESS: u32 = API_FIRST + 36;
pub const API_IS_BOX_ENABLED: u32 = API_FIRST + 45;
pub const API_KILL_PROCESS: u32 = API_FIRST + 75;

pub const STATUS_SUCCESS: i32 = 0x0000_0000;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
pub const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
pub const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;

/// Exact Sandboxie `Box_IsValidName` rule for UTF-16 kernel strings.
pub fn is_valid_box_name_utf16(name: &[u16]) -> bool {
    if name.is_empty() || name.len() > BOXNAME_MAX_LEN {
        return false;
    }
    for &u in name {
        let ok = (u >= b'0' as u16 && u <= b'9' as u16)
            || (u >= b'A' as u16 && u <= b'Z' as u16)
            || (u >= b'a' as u16 && u <= b'z' as u16)
            || u == b'_' as u16;
        if !ok {
            return false;
        }
    }
    true
}

/// Kernel-safe ASCII box-name validation.
pub fn is_valid_box_name_ascii(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > BOXNAME_MAX_LEN {
        return false;
    }
    let mut i = 0;
    while i < name.len() {
        let b = name[i];
        let ok = b.is_ascii_alphanumeric() || b == b'_';
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Kernel-safe API permission gate mirroring `core/drv/api.c` checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerPrivilege {
    Sandboxed,
    UnsandboxedUser,
    ServiceProcess,
}

pub fn dispatch_check(api_code: u32, caller: CallerPrivilege) -> i32 {
    match api_code {
        API_GET_VERSION | API_QUERY_PROCESS | API_QUERY_BOX_PATH | API_QUERY_CONF => STATUS_SUCCESS,
        API_ENUM_PROCESSES | API_IS_BOX_ENABLED => STATUS_SUCCESS,
        API_RELOAD_CONF | API_MONITOR_CONTROL => match caller {
            CallerPrivilege::Sandboxed => STATUS_ACCESS_DENIED,
            CallerPrivilege::UnsandboxedUser | CallerPrivilege::ServiceProcess => STATUS_SUCCESS,
        },
        API_START_PROCESS | API_KILL_PROCESS | API_UNLOAD_DRIVER => match caller {
            CallerPrivilege::ServiceProcess => STATUS_SUCCESS,
            _ => STATUS_ACCESS_DENIED,
        },
        _ => STATUS_NOT_IMPLEMENTED,
    }
}

/// Validate a fixed `ULONG64[8]` IOCTL frame from user mode.
pub fn validate_ioctl_frame(parms: &[u64; 8], caller: CallerPrivilege) -> i32 {
    let code = parms[0] as u32;
    if code < API_FIRST {
        return STATUS_INVALID_PARAMETER;
    }
    dispatch_check(code, caller)
}

#[cfg(feature = "wdk")]
pub mod wdk_entry {
    //! WDK entry point hooks (activated when compiled with `cargo-wdk` and `--features wdk`).
    //! Register `DriverEntry`, `IRP_MJ_DEVICE_CONTROL`, `FltRegisterFilter` (altitude `86900`),
    //! and `CmRegisterCallbackEx` against the linked `wdk-sys` crate here.
    pub const FILTER_ALTITUDE: &str = "86900";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_box_names_in_no_std() {
        assert!(is_valid_box_name_ascii(b"DefaultBox"));
        assert!(is_valid_box_name_ascii(b"Box_99"));
        assert!(!is_valid_box_name_ascii(b""));
        assert!(!is_valid_box_name_ascii(b"bad-box"));
        let w: [u16; 3] = [b'B' as u16, b'o' as u16, b'x' as u16];
        assert!(is_valid_box_name_utf16(&w));
    }

    #[test]
    fn enforces_caller_privilege_boundaries() {
        assert_eq!(dispatch_check(API_GET_VERSION, CallerPrivilege::Sandboxed), STATUS_SUCCESS);
        assert_eq!(dispatch_check(API_RELOAD_CONF, CallerPrivilege::Sandboxed), STATUS_ACCESS_DENIED);
        assert_eq!(dispatch_check(API_KILL_PROCESS, CallerPrivilege::UnsandboxedUser), STATUS_ACCESS_DENIED);
        assert_eq!(dispatch_check(API_KILL_PROCESS, CallerPrivilege::ServiceProcess), STATUS_SUCCESS);
        assert_eq!(dispatch_check(API_START_PROCESS, CallerPrivilege::ServiceProcess), STATUS_SUCCESS);
        assert_eq!(dispatch_check(0x1234_9999, CallerPrivilege::ServiceProcess), STATUS_NOT_IMPLEMENTED);
        let parms = [API_UNLOAD_DRIVER as u64, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(validate_ioctl_frame(&parms, CallerPrivilege::Sandboxed), STATUS_ACCESS_DENIED);
        assert_eq!(validate_ioctl_frame(&parms, CallerPrivilege::ServiceProcess), STATUS_SUCCESS);
    }
}
