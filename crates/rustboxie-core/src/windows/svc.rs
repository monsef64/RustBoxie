//! `SbieSvc` / `RustBoxieSvc` wire packet builders & Named Pipe IPC client.

use core::mem::size_of;
use core::ptr;

use rustboxie_proto::*;

use crate::error::{Error, Result};
use crate::windows::ffi::*;

/// Named pipe path exposed by `rustboxie_svc.exe`.
pub const RUSTBOXIE_SVC_PIPE: &str = r"\\.\pipe\RustBoxieSvc";

pub fn build_kill_one_packet(pid: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    let h = MsgHeader::new(12, MSGID_PROCESS_KILL_ONE).to_le_bytes();
    out[0..8].copy_from_slice(&h);
    out[8..12].copy_from_slice(&pid.to_le_bytes());
    out
}

pub fn build_kill_all_packet(session_id: u32, box_name: &str) -> Vec<u8> {
    let total = size_of::<ProcessKillAllReq>();
    let mut out = vec![0u8; total];
    let h = MsgHeader::new(total as u32, MSGID_PROCESS_KILL_ALL).to_le_bytes();
    out[0..8].copy_from_slice(&h);
    out[8..12].copy_from_slice(&session_id.to_le_bytes());
    let name_u16 = encode_boxname_utf16(box_name);
    for (i, unit) in name_u16.iter().enumerate() {
        let off = 12 + i * 2;
        out[off..off + 2].copy_from_slice(&unit.to_le_bytes());
    }
    out
}

pub fn build_ini_get_version_packet() -> [u8; 8] {
    MsgHeader::new(8, MSGID_SBIE_INI_GET_VERSION).to_le_bytes()
}

/// Send a framed `MsgHeader` packet to `\\.\pipe\RustBoxieSvc` and return the reply bytes.
pub fn send_request(packet: &[u8]) -> Result<Vec<u8>> {
    let pipe_w = to_wide_nul(RUSTBOXIE_SVC_PIPE);
    let h = unsafe {
        CreateFileW(
            pipe_w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(Error::Win32(
            unsafe { GetLastError() },
            "CreateFileW(RustBoxieSvc pipe)".into(),
        ));
    }
    let _guard = OwnedHandle(h);

    let mut written: DWORD = 0;
    let ok = unsafe {
        WriteFile(
            h,
            packet.as_ptr() as LPCVOID,
            packet.len() as DWORD,
            &mut written,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(Error::Win32(unsafe { GetLastError() }, "WriteFile(pipe)".into()));
    }

    let mut buf = vec![0u8; 4096];
    let mut read_bytes: DWORD = 0;
    let ok = unsafe {
        ReadFile(
            h,
            buf.as_mut_ptr() as LPVOID,
            buf.len() as DWORD,
            &mut read_bytes,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(Error::Win32(unsafe { GetLastError() }, "ReadFile(pipe)".into()));
    }
    buf.truncate(read_bytes as usize);
    Ok(buf)
}
