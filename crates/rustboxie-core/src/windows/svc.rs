//! `SbieSvc` wire packet builders for IPC interoperability (`\RPC Control\SbieSvcPort`).

use core::mem::size_of;

use rustboxie_proto::*;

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
