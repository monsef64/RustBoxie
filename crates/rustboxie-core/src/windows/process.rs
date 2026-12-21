//! Windows process enumeration, suspend, resume, and termination helpers.

use core::mem::size_of;

use rustboxie_proto::nt_success;

use crate::error::{Error, Result};
use crate::windows::ffi::*;

#[derive(Clone, Debug)]
pub struct OsProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe: String,
}

pub fn list_processes() -> Result<Vec<OsProcess>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return Err(Error::Win32(
            unsafe { GetLastError() },
            "CreateToolhelp32Snapshot".into(),
        ));
    }
    let _guard = OwnedHandle(snap);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as DWORD,
        cntUsage: 0,
        th32ProcessID: 0,
        th32DefaultHeapID: 0,
        th32ModuleID: 0,
        cntThreads: 0,
        th32ParentProcessID: 0,
        pcPriClassBase: 0,
        dwFlags: 0,
        szExeFile: [0u16; 260],
    };

    let mut out = Vec::new();
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        out.push(OsProcess {
            pid: entry.th32ProcessID,
            parent_pid: entry.th32ParentProcessID,
            exe: from_wide_nul(&entry.szExeFile),
        });
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    Ok(out)
}

pub fn kill_pid(pid: u32) -> Result<()> {
    let h = unsafe { OpenProcess(PROCESS_TERMINATE, FALSE, pid) };
    if h.is_null() {
        return Err(Error::Win32(unsafe { GetLastError() }, "OpenProcess".into()));
    }
    let _guard = OwnedHandle(h);
    let ok = unsafe { TerminateProcess(h, 1) };
    if ok == 0 {
        return Err(Error::Win32(
            unsafe { GetLastError() },
            "TerminateProcess".into(),
        ));
    }
    Ok(())
}

pub fn suspend_pid(pid: u32) -> Result<()> {
    let h = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid) };
    if h.is_null() {
        return Err(Error::Win32(unsafe { GetLastError() }, "OpenProcess".into()));
    }
    let _guard = OwnedHandle(h);
    let st = unsafe { NtSuspendProcess(h) };
    if nt_success(st) {
        Ok(())
    } else {
        Err(Error::Driver(st))
    }
}

pub fn resume_pid(pid: u32) -> Result<()> {
    let h = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid) };
    if h.is_null() {
        return Err(Error::Win32(unsafe { GetLastError() }, "OpenProcess".into()));
    }
    let _guard = OwnedHandle(h);
    let st = unsafe { NtResumeProcess(h) };
    if nt_success(st) {
        Ok(())
    } else {
        Err(Error::Driver(st))
    }
}

pub fn is_pid_alive(pid: u32) -> bool {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if h.is_null() {
        return false;
    }
    let _guard = OwnedHandle(h);
    let mut code: DWORD = 0;
    let ok = unsafe { GetExitCodeProcess(h, &mut code) };
    ok != 0 && code == 259 // STILL_ACTIVE
}
