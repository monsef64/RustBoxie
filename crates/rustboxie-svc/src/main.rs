//! Compact zero-dependency IPC service (`rustboxie_svc.exe`) implementing Sandboxie's
//! `MsgHeader` binary protocol over `\\.\pipe\RustBoxieSvc`.

use std::collections::VecDeque;
use std::sync::Mutex;

use rustboxie_core::BoxManager;
use rustboxie_proto::*;

/// Shared in-memory service state for handling `MsgHeader` requests.
pub struct ServiceState {
    pub config_path: Option<std::path::PathBuf>,
    pub queue: Mutex<VecDeque<Vec<u8>>>,
}

impl Default for ServiceState {
    fn default() -> Self {
        Self {
            config_path: None,
            queue: Mutex::new(VecDeque::new()),
        }
    }
}

/// Dispatch one binary `MsgHeader` packet and return the binary reply packet.
pub fn handle_packet(state: &ServiceState, req: &[u8]) -> Vec<u8> {
    if req.len() < 8 {
        return short_reply(STATUS_INVALID_PARAMETER as u32);
    }
    let header = MsgHeader::from_le_bytes([
        req[0], req[1], req[2], req[3], req[4], req[5], req[6], req[7],
    ]);
    let msgid = header.msgid_or_status;

    match msgid {
        MSGID_SBIE_INI_GET_VERSION => {
            let ver_w: Vec<u16> = RUSTBOXIE_VERSION
                .encode_utf16()
                .chain(core::iter::once(0))
                .collect();
            let total = 12 + ver_w.len() * 2;
            let mut out = Vec::with_capacity(total);
            out.extend_from_slice(&MsgHeader::new(total as u32, STATUS_SUCCESS as u32).to_le_bytes());
            out.extend_from_slice(&SBIE_ABI_VERSION.to_le_bytes());
            for u in ver_w {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        MSGID_PROCESS_KILL_ONE => {
            if req.len() < 12 {
                return short_reply(STATUS_INVALID_PARAMETER as u32);
            }
            let pid = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
            #[cfg(windows)]
            {
                match rustboxie_core::windows::process::kill_pid(pid) {
                    Ok(()) => short_reply(STATUS_SUCCESS as u32),
                    Err(_) => short_reply(STATUS_UNSUCCESSFUL as u32),
                }
            }
            #[cfg(not(windows))]
            {
                let _ = pid;
                short_reply(STATUS_SUCCESS as u32)
            }
        }
        MSGID_PROCESS_KILL_ALL => {
            if req.len() < 12 + BOXNAME_COUNT * 2 {
                return short_reply(STATUS_INVALID_PARAMETER as u32);
            }
            let mut units = [0u16; BOXNAME_COUNT];
            for i in 0..BOXNAME_COUNT {
                let off = 12 + i * 2;
                units[i] = u16::from_le_bytes([req[off], req[off + 1]]);
            }
            let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
            let box_name = String::from_utf16_lossy(&units[..end]);
            if let Ok(mgr) = BoxManager::open(state.config_path.clone()) {
                #[cfg(windows)]
                for p in mgr.state().load() {
                    if p.box_name.eq_ignore_ascii_case(&box_name) {
                        let _ = rustboxie_core::windows::process::kill_pid(p.pid);
                    }
                }
                let _ = mgr.state().remove_box(&box_name);
            }
            short_reply(STATUS_SUCCESS as u32)
        }
        MSGID_QUEUE_PUTREQ => {
            if let Ok(mut q) = state.queue.lock() {
                if q.len() < 1024 {
                    q.push_back(req[8..].to_vec());
                    return short_reply(STATUS_SUCCESS as u32);
                }
            }
            short_reply(STATUS_INSUFFICIENT_RESOURCES as u32)
        }
        MSGID_QUEUE_GETREQ => {
            if let Ok(mut q) = state.queue.lock() {
                if let Some(payload) = q.pop_front() {
                    let total = 8 + payload.len();
                    let mut out = Vec::with_capacity(total);
                    out.extend_from_slice(
                        &MsgHeader::new(total as u32, STATUS_SUCCESS as u32).to_le_bytes(),
                    );
                    out.extend_from_slice(&payload);
                    return out;
                }
            }
            short_reply(STATUS_NO_MORE_ENTRIES as u32)
        }
        MSGID_SBIE_INI_GET_PATH => {
            let path = BoxManager::open(state.config_path.clone())
                .map(|m| m.config_path.to_string_lossy().into_owned())
                .unwrap_or_default();
            let path_w: Vec<u16> = path.encode_utf16().chain(core::iter::once(0)).collect();
            let total = 8 + path_w.len() * 2;
            let mut out = Vec::with_capacity(total);
            out.extend_from_slice(&MsgHeader::new(total as u32, STATUS_SUCCESS as u32).to_le_bytes());
            for u in path_w {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        _ => short_reply(STATUS_NOT_IMPLEMENTED as u32),
    }
}

fn short_reply(status: u32) -> Vec<u8> {
    MsgHeader::new(8, status).to_le_bytes().to_vec()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("rustboxie_svc {RUSTBOXIE_VERSION} (ABI 0x{SBIE_ABI_VERSION:08X})");
        return;
    }

    #[cfg(windows)]
    {
        if let Err(e) = win_server::run_pipe_server(ServiceState::default()) {
            eprintln!("rustboxie_svc error: {e}");
            std::process::exit(1);
        }
    }
    #[cfg(not(windows))]
    {
        println!(
            "rustboxie_svc {RUSTBOXIE_VERSION}: named pipe listener requires Windows (protocol dispatcher ready)"
        );
    }
}

#[cfg(windows)]
mod win_server {
    use super::*;
    use core::ptr;
    use rustboxie_core::windows::ffi::*;
    use rustboxie_core::windows::svc::RUSTBOXIE_SVC_PIPE;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            lpName: LPCWSTR,
            dwOpenMode: DWORD,
            dwPipeMode: DWORD,
            nMaxInstances: DWORD,
            nOutBufferSize: DWORD,
            nInBufferSize: DWORD,
            nDefaultTimeOut: DWORD,
            lpSecurityAttributes: *const SECURITY_ATTRIBUTES,
        ) -> HANDLE;
        fn ConnectNamedPipe(hNamedPipe: HANDLE, lpOverlapped: LPVOID) -> BOOL;
        fn DisconnectNamedPipe(hNamedPipe: HANDLE) -> BOOL;
    }

    pub fn run_pipe_server(state: ServiceState) -> Result<(), String> {
        let pipe_w = to_wide_nul(RUSTBOXIE_SVC_PIPE);
        let mut buf = vec![0u8; 64 * 1024];

        loop {
            let h = unsafe {
                CreateNamedPipeW(
                    pipe_w.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    65536,
                    65536,
                    0,
                    ptr::null(),
                )
            };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return Err(format!("CreateNamedPipeW failed: {}", unsafe {
                    GetLastError()
                }));
            }

            let connected = unsafe { ConnectNamedPipe(h, ptr::null_mut()) };
            // ERROR_PIPE_CONNECTED (535) means the client connected between Create and Connect.
            if connected != 0 || unsafe { GetLastError() } == 535 {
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
                if ok != 0 && read_bytes >= 8 {
                    let reply = handle_packet(&state, &buf[..read_bytes as usize]);
                    let mut written: DWORD = 0;
                    unsafe {
                        WriteFile(
                            h,
                            reply.as_ptr() as LPCVOID,
                            reply.len() as DWORD,
                            &mut written,
                            ptr::null_mut(),
                        );
                    }
                }
                unsafe {
                    DisconnectNamedPipe(h);
                }
            }
            unsafe {
                CloseHandle(h);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_get_version_and_queue_roundtrip() {
        let state = ServiceState::default();
        let req = MsgHeader::new(8, MSGID_SBIE_INI_GET_VERSION).to_le_bytes();
        let rpl = handle_packet(&state, &req);
        let h = MsgHeader::from_le_bytes(rpl[0..8].try_into().unwrap());
        assert_eq!(h.msgid_or_status, STATUS_SUCCESS as u32);
        let abi = u32::from_le_bytes(rpl[8..12].try_into().unwrap());
        assert_eq!(abi, SBIE_ABI_VERSION);

        let mut put = MsgHeader::new(13, MSGID_QUEUE_PUTREQ).to_le_bytes().to_vec();
        put.extend_from_slice(b"hello");
        let put_rpl = handle_packet(&state, &put);
        assert_eq!(
            MsgHeader::from_le_bytes(put_rpl[0..8].try_into().unwrap()).msgid_or_status,
            STATUS_SUCCESS as u32
        );

        let get = MsgHeader::new(8, MSGID_QUEUE_GETREQ).to_le_bytes();
        let get_rpl = handle_packet(&state, &get);
        assert_eq!(&get_rpl[8..], b"hello");

        let empty_rpl = handle_packet(&state, &get);
        assert_eq!(
            MsgHeader::from_le_bytes(empty_rpl[0..8].try_into().unwrap()).msgid_or_status,
            STATUS_NO_MORE_ENTRIES as u32
        );
    }

    #[test]
    fn rejects_unknown_msgid_and_short_packet() {
        let state = ServiceState::default();
        let short = handle_packet(&state, &[1, 2, 3]);
        assert_eq!(
            MsgHeader::from_le_bytes(short[0..8].try_into().unwrap()).msgid_or_status,
            STATUS_INVALID_PARAMETER as u32
        );
        let unknown = handle_packet(&state, &MsgHeader::new(8, 0x9999).to_le_bytes());
        assert_eq!(
            MsgHeader::from_le_bytes(unknown[0..8].try_into().unwrap()).msgid_or_status,
            STATUS_NOT_IMPLEMENTED as u32
        );
    }
}
