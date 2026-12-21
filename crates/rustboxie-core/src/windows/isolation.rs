//! Native Windows process isolation engine:
//! - Restricted Tokens (`DISABLE_MAX_PRIVILEGE | LUA_TOKEN`)
//! - Low Integrity Level (`S-1-16-4096`)
//! - Optional AppContainer (`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`)
//! - Job Objects (active process cap, memory caps, UI restrictions, kill-on-close)
//! - Redirected `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP`, `TMP` inside box `FileRoot`

use core::mem::size_of;
use core::ptr;
use std::collections::BTreeMap;
use std::env;

use rustboxie_conf::BoxPolicy;

use crate::box_mgr::{BoxPaths, RunOptions, RunResult};
use crate::error::{Error, Result};
use crate::windows::appcontainer;
use crate::windows::ffi::*;

const LOW_INTEGRITY_SID: &str = "S-1-16-4096";

pub fn current_session_id() -> u32 {
    let mut sid: DWORD = 0;
    unsafe {
        let pid = GetCurrentProcessId();
        let _ = ProcessIdToSessionId(pid, &mut sid);
    }
    sid
}

pub fn current_user_sid() -> Option<String> {
    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return None;
    }
    let _tok = OwnedHandle(token);
    let mut needed: DWORD = 0;
    unsafe {
        GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr() as LPVOID,
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    // First pointer in TOKEN_USER is SID_AND_ATTRIBUTES.Sid.
    let sid_ptr = unsafe { *(buf.as_ptr() as *const LPVOID) };
    if sid_ptr.is_null() {
        return None;
    }
    let mut str_sid: LPWSTR = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(sid_ptr, &mut str_sid) };
    if ok == 0 || str_sid.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while *str_sid.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(core::slice::from_raw_parts(str_sid, len));
        LocalFree(str_sid as LPVOID);
        Some(s)
    }
}

fn create_sandbox_job(policy: &BoxPolicy) -> Result<OwnedHandle> {
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(Error::Win32(unsafe { GetLastError() }, "CreateJobObjectW".into()));
    }
    let owned = OwnedHandle(job);

    let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    ext.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

    if let Some(max_procs) = policy.profile.process_number_limit {
        if max_procs > 0 {
            ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            ext.BasicLimitInformation.ActiveProcessLimit = max_procs;
        }
    }
    if let Some(proc_mb) = policy.profile.process_memory_limit_mb {
        if proc_mb > 0 {
            ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            ext.ProcessMemoryLimit = (proc_mb as usize).saturating_mul(1024 * 1024);
        }
    }
    if let Some(tot_mb) = policy.profile.total_memory_limit_mb {
        if tot_mb > 0 {
            ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            ext.JobMemoryLimit = (tot_mb as usize).saturating_mul(1024 * 1024);
        }
    }

    let ok = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &mut ext as *mut _ as LPVOID,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as DWORD,
        )
    };
    if ok == 0 {
        return Err(Error::Win32(
            unsafe { GetLastError() },
            "SetInformationJobObject(ExtendedLimit)".into(),
        ));
    }

    if policy.profile.block_clipboard || policy.profile.privacy_mode {
        let mut ui = JOBOBJECT_BASIC_UI_RESTRICTIONS::default();
        ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS;
        if policy.profile.block_clipboard {
            ui.UIRestrictionsClass |=
                JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
        }
        if policy.profile.privacy_mode {
            ui.UIRestrictionsClass |= JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_GLOBALATOMS;
        }
        let _ = unsafe {
            SetInformationJobObject(
                job,
                JobObjectBasicUIRestrictions,
                &mut ui as *mut _ as LPVOID,
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as DWORD,
            )
        };
    }

    Ok(owned)
}

fn create_restricted_token(drop_admin: bool, low_integrity: bool) -> Result<OwnedHandle> {
    let mut cur_tok: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS_BASIC, &mut cur_tok) };
    if ok == 0 || cur_tok.is_null() {
        return Err(Error::Win32(unsafe { GetLastError() }, "OpenProcessToken".into()));
    }
    let _cur = OwnedHandle(cur_tok);

    let flags = if drop_admin {
        DISABLE_MAX_PRIVILEGE | LUA_TOKEN
    } else {
        SANDBOX_INERT
    };

    let mut new_tok: HANDLE = ptr::null_mut();
    let ok = unsafe {
        CreateRestrictedToken(
            cur_tok,
            flags,
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null(),
            &mut new_tok,
        )
    };
    if ok == 0 || new_tok.is_null() {
        return Err(Error::Win32(
            unsafe { GetLastError() },
            "CreateRestrictedToken".into(),
        ));
    }
    let owned = OwnedHandle(new_tok);

    if low_integrity {
        let sid_w = to_wide_nul(LOW_INTEGRITY_SID);
        let mut sid: LPVOID = ptr::null_mut();
        let ok = unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &mut sid) };
        if ok != 0 && !sid.is_null() {
            let sid_len = unsafe { GetLengthSid(sid) } as usize;
            let hdr_len = size_of::<TOKEN_MANDATORY_LABEL>();
            let mut buf = vec![0u8; hdr_len + sid_len];
            unsafe {
                ptr::copy_nonoverlapping(sid as *const u8, buf.as_mut_ptr().add(hdr_len), sid_len);
                let sid_copy_ptr = buf.as_mut_ptr().add(hdr_len) as LPVOID;
                let tml = TOKEN_MANDATORY_LABEL {
                    Label: SID_AND_ATTRIBUTES {
                        Sid: sid_copy_ptr,
                        Attributes: SE_GROUP_INTEGRITY,
                    },
                };
                ptr::write(buf.as_mut_ptr() as *mut TOKEN_MANDATORY_LABEL, tml);
                let _ = SetTokenInformation(
                    new_tok,
                    TOKEN_INTEGRITY_LEVEL,
                    buf.as_ptr() as LPCVOID,
                    buf.len() as DWORD,
                );
                LocalFree(sid);
            }
        }
    }

    Ok(owned)
}

fn build_command_line(program: &str, args: &[String]) -> Vec<u16> {
    let mut cmd = String::new();
    quote_win_arg(program, &mut cmd);
    for arg in args {
        cmd.push(' ');
        quote_win_arg(arg, &mut cmd);
    }
    to_wide_nul(&cmd)
}

fn quote_win_arg(arg: &str, out: &mut String) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..backslashes * 2 + 1 {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
}

fn format_drive_letters(letters: &[u8]) -> String {
    letters
        .iter()
        .map(|&b| (b as char).to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn build_env_block(opts: &RunOptions, policy: &BoxPolicy, paths: &BoxPaths) -> Vec<u16> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in env::vars() {
        map.insert(k, v);
    }
    map.insert("USERPROFILE".into(), paths.user_dir.to_string_lossy().into_owned());
    map.insert("HOME".into(), paths.user_dir.to_string_lossy().into_owned());
    map.insert("APPDATA".into(), paths.appdata_dir.to_string_lossy().into_owned());
    map.insert("LOCALAPPDATA".into(), paths.local_appdata_dir.to_string_lossy().into_owned());
    map.insert("TEMP".into(), paths.temp_dir.to_string_lossy().into_owned());
    map.insert("TMP".into(), paths.temp_dir.to_string_lossy().into_owned());
    map.insert("RUSTBOXIE_BOX".into(), opts.box_name.clone());
    map.insert("RUSTBOXIE_ROOT".into(), paths.file_root.to_string_lossy().into_owned());
    map.insert(
        "RUSTBOXIE_BLOCK_NET".into(),
        if policy.profile.block_network_files { "1" } else { "0" }.into(),
    );
    map.insert(
        "RUSTBOXIE_IPC_ISOLATION".into(),
        if policy.profile.disable_ipc_isolation { "0" } else { "1" }.into(),
    );
    if policy.profile.allow_hard_drives {
        map.insert("RUSTBOXIE_ALLOW_DRIVES".into(), "1".into());
    }
    if !policy.open_drives().is_empty() {
        map.insert("RUSTBOXIE_OPEN_DRIVES".into(), format_drive_letters(policy.open_drives()));
    }
    if policy.all_read_drives() {
        map.insert("RUSTBOXIE_READ_DRIVES".into(), "*".into());
    } else if !policy.read_drives().is_empty() {
        map.insert("RUSTBOXIE_READ_DRIVES".into(), format_drive_letters(policy.read_drives()));
    }
    if policy.all_closed_drives() {
        map.insert("RUSTBOXIE_CLOSED_DRIVES".into(), "*".into());
    } else if !policy.closed_drives().is_empty() {
        map.insert("RUSTBOXIE_CLOSED_DRIVES".into(), format_drive_letters(policy.closed_drives()));
    }
    for (k, v) in &opts.env_overrides {
        map.insert(k.clone(), v.clone());
    }

    let mut block = Vec::with_capacity(2048);
    for (k, v) in map {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

pub fn launch_sandboxed(
    opts: &RunOptions,
    policy: &BoxPolicy,
    paths: &BoxPaths,
) -> Result<RunResult> {
    let use_ac = opts.use_appcontainer || policy.profile.app_compartment;
    let drop_admin = opts.drop_admin || policy.profile.drop_admin_rights;
    let low_il = opts.low_integrity || policy.profile.privacy_mode || drop_admin;

    let job = create_sandbox_job(policy)?;
    let mut cmdline = build_command_line(&opts.program, &opts.args);
    let mut env_block = build_env_block(opts, policy, paths);
    let workdir = opts.workdir.as_deref().unwrap_or(&paths.user_dir);
    let workdir_w = to_wide_nul(&workdir.to_string_lossy());
    let title_w = to_wide_nul(&format!(
        "{} [{}]{}",
        opts.program,
        opts.box_name,
        rustboxie_proto::TITLE_SUFFIX
    ));

    let mut si = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW::default(),
        lpAttributeList: ptr::null_mut(),
    };
    si.StartupInfo.cb = size_of::<STARTUPINFOW>() as DWORD;
    si.StartupInfo.lpTitle = title_w.as_ptr() as LPWSTR;

    // Optional private Win32 desktop isolation (blocks cross-desktop window messaging/snooping).
    let mut desktop_name_w: Option<Vec<u16>> = None;
    let mut desktop_handle: HANDLE = ptr::null_mut();
    if opts.private_desktop || policy.profile.block_screenshots {
        let dname = format!("RustBoxie_{}", opts.box_name);
        let dw = to_wide_nul(&dname);
        let dh = unsafe {
            CreateDesktopW(
                dw.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                0,
                DESKTOP_ALL_ACCESS,
                ptr::null(),
            )
        };
        if !dh.is_null() {
            desktop_handle = dh;
            desktop_name_w = Some(dw);
            si.StartupInfo.lpDesktop = desktop_name_w.as_ref().unwrap().as_ptr() as LPWSTR;
        }
    }

    let mut pi = PROCESS_INFORMATION::default();
    let mut mode = String::from("restricted-token");
    let mut creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP;

    if use_ac {
        if let Ok(ac_sid) = appcontainer::ensure_profile(&opts.box_name) {
            let mut sec_caps = SECURITY_CAPABILITIES {
                AppContainerSid: ac_sid.0,
                Capabilities: ptr::null_mut(),
                CapabilityCount: 0,
                Reserved: 0,
            };
            let mut attr_size: SIZE_T = 0;
            unsafe {
                InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size);
            }
            if attr_size == 0 {
                // Skip AppContainer attribute list allocation if sizing failed.
            } else {
                let mut attr_buf = vec![0u8; attr_size];
                let init_ok = unsafe {
                    InitializeProcThreadAttributeList(
                        attr_buf.as_mut_ptr() as LPVOID,
                        1,
                        0,
                        &mut attr_size,
                    )
                };
                if init_ok != 0 {
                    let upd_ok = unsafe {
                        UpdateProcThreadAttribute(
                            attr_buf.as_mut_ptr() as LPVOID,
                            0,
                            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                            &mut sec_caps as *mut _ as LPCVOID,
                            size_of::<SECURITY_CAPABILITIES>(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                        )
                    };
                    if upd_ok != 0 {
                        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as DWORD;
                        si.lpAttributeList = attr_buf.as_mut_ptr() as LPVOID;
                        creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
                        mode = "appcontainer".to_string();

                        let ok = unsafe {
                            CreateProcessW(
                                ptr::null(),
                                cmdline.as_mut_ptr(),
                                ptr::null(),
                                ptr::null(),
                                FALSE,
                                creation_flags,
                                env_block.as_mut_ptr() as LPVOID,
                                workdir_w.as_ptr(),
                                &si.StartupInfo,
                                &mut pi,
                            )
                        };
                        unsafe {
                            DeleteProcThreadAttributeList(attr_buf.as_mut_ptr() as LPVOID);
                        }
                        if ok == 0 {
                            return Err(Error::Win32(
                                unsafe { GetLastError() },
                                "CreateProcessW(AppContainer)".into(),
                            ));
                        }
                    } else {
                        unsafe {
                            DeleteProcThreadAttributeList(attr_buf.as_mut_ptr() as LPVOID);
                        }
                    }
                }
            }
        }
    }

    if pi.hProcess.is_null() {
        let token = create_restricted_token(drop_admin, low_il)?;
        let ok = unsafe {
            CreateProcessAsUserW(
                token.0,
                ptr::null(),
                cmdline.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                FALSE,
                creation_flags,
                env_block.as_mut_ptr() as LPVOID,
                workdir_w.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            )
        };
        if ok == 0 {
            // Fallback to normal CreateProcessW inside Job Object if CreateProcessAsUserW lacks privilege.
            let ok2 = unsafe {
                CreateProcessW(
                    ptr::null(),
                    cmdline.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    FALSE,
                    creation_flags,
                    env_block.as_mut_ptr() as LPVOID,
                    workdir_w.as_ptr(),
                    &si.StartupInfo,
                    &mut pi,
                )
            };
            if ok2 == 0 {
                return Err(Error::Win32(
                    unsafe { GetLastError() },
                    "CreateProcessW(fallback)".into(),
                ));
            }
            mode = "job-isolated".to_string();
        }
    }

    let proc_handle = OwnedHandle(pi.hProcess);
    let thread_handle = OwnedHandle(pi.hThread);

    let assigned = unsafe { AssignProcessToJobObject(job.0, proc_handle.0) };
    if assigned == 0 {
        // Still allow continuing if running under a nested non-breakable job on older Windows.
    }

    // Optional hook DLL injection (`rustboxie_hook.dll` next to executable).
    if opts.inject_hook {
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                let dll = dir.join("rustboxie_hook.dll");
                if dll.is_file() {
                    let _ = inject_dll(proc_handle.0, &dll.to_string_lossy());
                }
            }
        }
    }

    unsafe {
        ResumeThread(thread_handle.0);
    }

    let exit_code = if opts.wait {
        unsafe {
            WaitForSingleObject(proc_handle.0, INFINITE);
            let mut code: DWORD = 0;
            GetExitCodeProcess(proc_handle.0, &mut code);
            if !desktop_handle.is_null() {
                CloseDesktop(desktop_handle);
            }
            Some(code as i32)
        }
    } else {
        // Leak job handle intentionally when detached so KILL_ON_JOB_CLOSE doesn't immediately kill it.
        core::mem::forget(job);
        None
    };

    Ok(RunResult {
        pid: pi.dwProcessId,
        box_name: opts.box_name.clone(),
        mode,
        exit_code,
    })
}

fn inject_dll(process_handle: HANDLE, dll_path: &str) -> Result<()> {
    let dll_w = to_wide_nul(dll_path);
    let byte_len = dll_w.len() * 2;
    let remote = unsafe {
        VirtualAllocEx(
            process_handle,
            ptr::null_mut(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() {
        return Err(Error::Win32(unsafe { GetLastError() }, "VirtualAllocEx".into()));
    }
    let mut written: SIZE_T = 0;
    let ok = unsafe {
        WriteProcessMemory(
            process_handle,
            remote,
            dll_w.as_ptr() as LPCVOID,
            byte_len,
            &mut written,
        )
    };
    if ok == 0 {
        unsafe { VirtualFreeEx(process_handle, remote, 0, MEM_RELEASE) };
        return Err(Error::Win32(
            unsafe { GetLastError() },
            "WriteProcessMemory".into(),
        ));
    }
    let k32_name = to_wide_nul("kernel32.dll");
    let k32 = unsafe { GetModuleHandleW(k32_name.as_ptr()) };
    let load_lib = unsafe { GetProcAddress(k32, b"LoadLibraryW\0".as_ptr()) };
    if load_lib.is_null() {
        unsafe { VirtualFreeEx(process_handle, remote, 0, MEM_RELEASE) };
        return Err(Error::Message("LoadLibraryW not resolved".into()));
    }
    let mut tid: DWORD = 0;
    let th = unsafe {
        CreateRemoteThread(
            process_handle,
            ptr::null(),
            0,
            load_lib,
            remote,
            0,
            &mut tid,
        )
    };
    if th.is_null() {
        unsafe { VirtualFreeEx(process_handle, remote, 0, MEM_RELEASE) };
        return Err(Error::Win32(
            unsafe { GetLastError() },
            "CreateRemoteThread".into(),
        ));
    }
    unsafe {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        VirtualFreeEx(process_handle, remote, 0, MEM_RELEASE);
    }
    Ok(())
}
