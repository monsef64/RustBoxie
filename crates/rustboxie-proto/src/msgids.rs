//! `SbieSvc` wire message IDs and packet headers (`core/svc/msgids.h`, `ProcessWire.h`, `SbieIniWire.h`).

use crate::version::BOXNAME_COUNT;

// Protected Storage
pub const MSGID_PSTORE: u32 = 0x1100;
pub const MSGID_PSTORE_GET_TYPE_INFO: u32 = 0x1101;
pub const MSGID_PSTORE_GET_SUBTYPE_INFO: u32 = 0x1102;
pub const MSGID_PSTORE_READ_ITEM: u32 = 0x1103;
pub const MSGID_PSTORE_ENUM_TYPES: u32 = 0x1104;
pub const MSGID_PSTORE_ENUM_ITEMS: u32 = 0x1105;

// Process Server
pub const MSGID_PROCESS: u32 = 0x1200;
pub const MSGID_PROCESS_CHECK_INIT_COMPLETE: u32 = 0x1201;
pub const MSGID_PROCESS_KILL_ONE: u32 = 0x1203;
pub const MSGID_PROCESS_KILL_ALL: u32 = 0x1204;
pub const MSGID_PROCESS_RUN_SANDBOXED: u32 = 0x1205;
pub const MSGID_PROCESS_SET_DEVICE_MAP: u32 = 0x1206;
pub const MSGID_PROCESS_OPEN_DEVICE_MAP: u32 = 0x1207;
pub const MSGID_PROCESS_RUN_UPDATER: u32 = 0x1208;
pub const MSGID_PROCESS_GET_INFO: u32 = 0x1209;
pub const MSGID_PROCESS_SUSPEND_RESUME_ONE: u32 = 0x120A;
pub const MSGID_PROCESS_SUSPEND_RESUME_ALL: u32 = 0x120B;

// Service Server
pub const MSGID_SERVICE: u32 = 0x1300;
pub const MSGID_SERVICE_START: u32 = 0x1301;
pub const MSGID_SERVICE_QUERY: u32 = 0x1302;
pub const MSGID_SERVICE_LIST: u32 = 0x1303;
pub const MSGID_SERVICE_RUN: u32 = 0x1304;
pub const MSGID_SERVICE_UAC: u32 = 0x1305;

// Terminal Server
pub const MSGID_TERMINAL: u32 = 0x1400;
pub const MSGID_TERMINAL_QUERY_INFO: u32 = 0x1411;
pub const MSGID_TERMINAL_CHECK_TYPE: u32 = 0x1412;
pub const MSGID_TERMINAL_GET_NAME: u32 = 0x1413;
pub const MSGID_TERMINAL_GET_PROPERTY: u32 = 0x1414;
pub const MSGID_TERMINAL_DISCONNECT: u32 = 0x1415;
pub const MSGID_TERMINAL_GET_USER_TOKEN: u32 = 0x1416;

// Named Pipe Server
pub const MSGID_NAMED_PIPE: u32 = 0x1500;
pub const MSGID_NAMED_PIPE_OPEN: u32 = 0x1501;
pub const MSGID_NAMED_PIPE_CLOSE: u32 = 0x1502;
pub const MSGID_NAMED_PIPE_SET: u32 = 0x1503;
pub const MSGID_NAMED_PIPE_READ: u32 = 0x1504;
pub const MSGID_NAMED_PIPE_WRITE: u32 = 0x1505;
pub const MSGID_NAMED_PIPE_LPC_CONNECT: u32 = 0x1506;
pub const MSGID_NAMED_PIPE_LPC_REQUEST: u32 = 0x1507;
pub const MSGID_NAMED_PIPE_ALPC_REQUEST: u32 = 0x1508;
pub const MSGID_NAMED_PIPE_NOTIFICATION: u32 = 0x15FF;

// File Server
pub const MSGID_FILE: u32 = 0x1700;
pub const MSGID_FILE_SET_ATTRIBUTES: u32 = 0x1701;
pub const MSGID_FILE_SET_SHORT_NAME: u32 = 0x1702;
pub const MSGID_FILE_LOAD_KEY: u32 = 0x1703;
pub const MSGID_FILE_GET_ALL_HANDLES: u32 = 0x1704;
pub const MSGID_FILE_IMPERSONATION_REQUESTS: u32 = 0x1780;
pub const MSGID_FILE_SET_REPARSE_POINT: u32 = 0x1781;
pub const MSGID_FILE_OPEN_WOW64_KEY: u32 = 0x1782;
pub const MSGID_FILE_CHECK_KEY_EXISTS: u32 = 0x1783;

// Sandboxie.ini Server
pub const MSGID_SBIE_INI: u32 = 0x1800;
pub const MSGID_SBIE_INI_GET_USER: u32 = 0x1801;
pub const MSGID_SBIE_INI_GET_PATH: u32 = 0x1802;
pub const MSGID_SBIE_INI_TEMPLATE: u32 = 0x1806;
pub const MSGID_SBIE_INI_SET_PASSWORD: u32 = 0x1807;
pub const MSGID_SBIE_INI_TEST_PASSWORD: u32 = 0x1808;
pub const MSGID_SBIE_INI_GET_SETTING: u32 = 0x1810;
pub const MSGID_SBIE_INI_SET_SETTING: u32 = 0x1811;
pub const MSGID_SBIE_INI_ADD_SETTING: u32 = 0x1812;
pub const MSGID_SBIE_INI_INS_SETTING: u32 = 0x1813;
pub const MSGID_SBIE_INI_DEL_SETTING: u32 = 0x1814;
pub const MSGID_SBIE_INI_GET_VERSION: u32 = 0x18AA;
pub const MSGID_SBIE_INI_GET_WAIT_HANDLE: u32 = 0x18AB;

// NetAPI Server
pub const MSGID_NETAPI: u32 = 0x1A00;
pub const MSGID_NETAPI_USE_ADD: u32 = 0x1A01;

// COM Server
pub const MSGID_COM: u32 = 0x1B00;
pub const MSGID_COM_GET_CLASS_OBJECT: u32 = 0x1B01;
pub const MSGID_COM_CREATE_INSTANCE: u32 = 0x1B02;
pub const MSGID_COM_QUERY_INTERFACE: u32 = 0x1B03;
pub const MSGID_COM_ADD_REF_RELEASE: u32 = 0x1B04;
pub const MSGID_COM_INVOKE_METHOD: u32 = 0x1B05;
pub const MSGID_COM_UNMARSHAL_INTERFACE: u32 = 0x1B06;
pub const MSGID_COM_MARSHAL_INTERFACE: u32 = 0x1B07;
pub const MSGID_COM_CRYPT_PROTECT_DATA: u32 = 0x1B81;

// IP Helper Server
pub const MSGID_IPHLP: u32 = 0x1C00;
pub const MSGID_IPHLP_CREATE_FILE: u32 = 0x1C01;
pub const MSGID_IPHLP_CLOSE_HANDLE: u32 = 0x1C02;
pub const MSGID_IPHLP_SEND_ECHO: u32 = 0x1C03;

// ImBox Server
pub const MSGID_IMBOX: u32 = 0x1D00;
pub const MSGID_IMBOX_CREATE: u32 = 0x1D01;
pub const MSGID_IMBOX_MOUNT: u32 = 0x1D02;
pub const MSGID_IMBOX_UNMOUNT: u32 = 0x1D03;
pub const MSGID_IMBOX_ENUM: u32 = 0x1D04;
pub const MSGID_IMBOX_QUERY: u32 = 0x1D05;
pub const MSGID_IMBOX_UPDATE: u32 = 0x1D06;

// Queue Server
pub const MSGID_QUEUE: u32 = 0x1E00;
pub const MSGID_QUEUE_CREATE: u32 = 0x1E01;
pub const MSGID_QUEUE_GETREQ: u32 = 0x1E02;
pub const MSGID_QUEUE_PUTRPL: u32 = 0x1E03;
pub const MSGID_QUEUE_PUTREQ: u32 = 0x1E04;
pub const MSGID_QUEUE_GETRPL: u32 = 0x1E05;
pub const MSGID_QUEUE_STARTUP: u32 = 0x1E10;

// Epmapper Server
pub const MSGID_EPMAPPER: u32 = 0x1F00;
pub const MSGID_EPMAPPER_GET_PORT_NAME: u32 = 0x1F01;

/// Common header for all `SbieSvc` wire messages (`MSG_HEADER`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsgHeader {
    pub length: u32,
    /// `msgid` on request, `status` on reply.
    pub msgid_or_status: u32,
}

impl MsgHeader {
    #[inline]
    pub const fn new(length: u32, msgid: u32) -> Self {
        Self {
            length,
            msgid_or_status: msgid,
        }
    }

    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&self.length.to_le_bytes());
        out[4..8].copy_from_slice(&self.msgid_or_status.to_le_bytes());
        out
    }

    pub fn from_le_bytes(bytes: [u8; 8]) -> Self {
        Self {
            length: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            msgid_or_status: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }
}

/// Request to terminate a single sandboxed PID (`MSGID_PROCESS_KILL_ONE`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcessKillOneReq {
    pub h: MsgHeader,
    pub pid: u32,
}

/// Request to terminate all processes in a box (`MSGID_PROCESS_KILL_ALL`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcessKillAllReq {
    pub h: MsgHeader,
    pub session_id: u32,
    pub boxname: [u16; BOXNAME_COUNT],
}

/// Request to launch a process via `SbieSvc` (`MSGID_PROCESS_RUN_SANDBOXED`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcessRunSandboxedReq {
    pub h: MsgHeader,
    pub boxname: [u16; BOXNAME_COUNT],
    pub cmd_ofs: u32,
    pub cmd_len: u32,
    pub dir_ofs: u32,
    pub dir_len: u32,
    pub env_ofs: u32,
    pub env_len: u32,
    pub si_flags: u32,
    pub si_show_window: u32,
    pub creation_flags: u32,
}

/// Reply from `MSGID_PROCESS_RUN_SANDBOXED`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessRunSandboxedRpl {
    pub h: MsgHeader,
    pub h_process: u64,
    pub h_thread: u64,
    pub process_id: u32,
    pub thread_id: u32,
}

/// Encode a UTF-8 box name into a fixed-length NUL-terminated UTF-16 buffer.
pub fn encode_boxname_utf16(name: &str) -> [u16; BOXNAME_COUNT] {
    let mut out = [0u16; BOXNAME_COUNT];
    for (dst, ch) in out.iter_mut().take(BOXNAME_COUNT - 1).zip(name.encode_utf16()) {
        *dst = ch;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn wire_struct_sizes_match_c_headers() {
        assert_eq!(size_of::<MsgHeader>(), 8);
        assert_eq!(size_of::<ProcessKillOneReq>(), 12);
        assert_eq!(size_of::<ProcessKillAllReq>(), 12 + BOXNAME_COUNT * 2);
        assert_eq!(size_of::<ProcessRunSandboxedRpl>(), 32);
    }

    #[test]
    fn header_roundtrip() {
        let h = MsgHeader::new(12, MSGID_PROCESS_KILL_ONE);
        assert_eq!(MsgHeader::from_le_bytes(h.to_le_bytes()), h);
    }
}
