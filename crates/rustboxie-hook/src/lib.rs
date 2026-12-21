//! Compact zero-dependency Windows IAT hook & copy-on-write path redirection DLL.
//!
//! Exports C ABI functions usable by injected processes or host tools:
//! - `rustboxie_hook_version()`
//! - `rustboxie_hook_init()`
//! - `rustboxie_hook_translate_path(src_utf16, dst_utf16, dst_cap)`
//! - `rustboxie_hook_format_title(src_utf16, dst_utf16, dst_cap)`
//!
//! On Windows `DLL_PROCESS_ATTACH`, reads `RUSTBOXIE_BOX` and `RUSTBOXIE_ROOT` from the
//! environment and installs safe PE32+/ARM64 IAT hooks for:
//! - `kernel32.dll!CreateFileW` (redirects writes/creations into `<FileRoot>\drive\<X>\...`)
//! - `kernel32.dll!DeleteFileW` (redirects deletion into sandbox to protect host files)
//! - `kernel32.dll!CreateDirectoryW` (redirects directory creation into sandbox)
//! - `kernel32.dll!CreateMutexW` / `CreateMutexExW` / `OpenMutexW` (per-box namespace)
//! - `kernel32.dll!CreateEventW` / `OpenEventW` (per-box namespace)
//! - `kernel32.dll!CreateSemaphoreW` / `OpenSemaphoreW` (per-box namespace)
//! - `kernel32.dll!CreateFileMappingW` / `OpenFileMappingW` (per-box namespace)
//! - `user32.dll!SetWindowTextW` (appends ` [RB]` RustBoxie marker to window titles)
//! - `user32.dll!FindWindowW` / `FindWindowExW` (hides windows owned by other boxes/host)

use core::ffi::c_void;
use std::env;
use std::sync::OnceLock;

use rustboxie_core::path_xlat::translate_to_sandbox;
use rustboxie_proto::{SBIE_ABI_VERSION, TITLE_SUFFIX};

struct HookState {
    box_name: String,
    file_root: String,
    block_network_files: bool,
    ipc_isolation: bool,
    allow_hard_drives: bool,
    all_read_drives: bool,
    all_closed_drives: bool,
    open_drives: Vec<u8>,
    read_drives: Vec<u8>,
    closed_drives: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DriveRule {
    Redirect,
    AllowDirect,
    ReadOnly,
    Deny,
}

fn parse_drive_env(var_name: &str) -> (Vec<u8>, bool) {
    let raw = env::var(var_name).unwrap_or_default();
    let mut out = Vec::new();
    let mut all = false;
    for part in raw.split(',') {
        let s = part.trim();
        if s == "*" || s.eq_ignore_ascii_case("all") {
            all = true;
        } else if let Some(ch) = s.bytes().next() {
            if ch.is_ascii_alphabetic() {
                let u = ch.to_ascii_uppercase();
                if !out.contains(&u) {
                    out.push(u);
                }
            }
        }
    }
    (out, all)
}

fn extract_drive(path: &str) -> Option<u8> {
    let s = path.strip_prefix(r"\\?\").unwrap_or(path);
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        if b.len() == 2 || b[2] == b'\\' || b[2] == b'/' {
            return Some(b[0].to_ascii_uppercase());
        }
    }
    None
}

static STATE: OnceLock<HookState> = OnceLock::new();

fn state() -> Option<&'static HookState> {
    STATE.get()
}

pub fn init_from_env() -> bool {
    let box_name = env::var("RUSTBOXIE_BOX").unwrap_or_default();
    let file_root = env::var("RUSTBOXIE_ROOT").unwrap_or_default();
    if box_name.is_empty() || file_root.is_empty() {
        return false;
    }
    let block_network_files = env::var("RUSTBOXIE_BLOCK_NET")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("y"))
        .unwrap_or(true);
    let ipc_isolation = env::var("RUSTBOXIE_IPC_ISOLATION")
        .map(|v| !(v == "0" || v.eq_ignore_ascii_case("n")))
        .unwrap_or(true);
    let allow_hard_drives = env::var("RUSTBOXIE_ALLOW_DRIVES")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("y"))
        .unwrap_or(false);
    let (open_drives, open_all) = parse_drive_env("RUSTBOXIE_OPEN_DRIVES");
    let (read_drives, all_read_drives) = parse_drive_env("RUSTBOXIE_READ_DRIVES");
    let (closed_drives, all_closed_drives) = parse_drive_env("RUSTBOXIE_CLOSED_DRIVES");
    let _ = STATE.set(HookState {
        box_name,
        file_root,
        block_network_files,
        ipc_isolation,
        allow_hard_drives: allow_hard_drives || open_all,
        all_read_drives,
        all_closed_drives,
        open_drives,
        read_drives,
        closed_drives,
    });
    true
}

/// Namespace a named Win32 kernel IPC object (`Mutex`, `Event`, `Semaphore`, `FileMapping`)
/// so the same application can run simultaneously in different sandboxes without colliding
/// on single-instance locks.
pub fn namespace_ipc_name(box_name: &str, raw_name: &str) -> String {
    if raw_name.is_empty() || box_name.is_empty() {
        return raw_name.to_string();
    }
    let prefix = format!(r"Local\RB_{box_name}_");
    if raw_name.starts_with(&prefix) {
        return raw_name.to_string();
    }
    let stripped = if let Some(rest) = strip_prefix_ci(raw_name, r"Global\") {
        rest
    } else if let Some(rest) = strip_prefix_ci(raw_name, r"Local\") {
        rest
    } else if let Some(rest) = strip_prefix_ci(raw_name, r"Session\") {
        rest.split_once('\\').map(|(_, r)| r).unwrap_or(rest)
    } else {
        raw_name
    };
    let clean: String = stripped
        .chars()
        .map(|c| if c == '\\' { '_' } else { c })
        .collect();
    let mut out = format!("{prefix}{clean}");
    if out.len() > 250 {
        out.truncate(250);
    }
    out
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let plen = prefix.len();
    if s.len() >= plen && s.is_char_boundary(plen) && s[..plen].eq_ignore_ascii_case(prefix) {
        Some(&s[plen..])
    } else {
        None
    }
}

fn eval_drive_with(st: &HookState, path: &str) -> DriveRule {
    let Some(letter) = extract_drive(path) else {
        return DriveRule::Redirect;
    };
    if st.all_closed_drives || st.closed_drives.contains(&letter) {
        return DriveRule::Deny;
    }
    if st.all_read_drives || st.read_drives.contains(&letter) {
        return DriveRule::ReadOnly;
    }
    if st.allow_hard_drives || st.open_drives.contains(&letter) {
        return DriveRule::AllowDirect;
    }
    DriveRule::Redirect
}

/// Pure helper: translate a host path using active hook policy.
pub fn redirect_path(path: &str) -> Option<String> {
    let st = state()?;
    redirect_path_with(st, path)
}

fn redirect_path_with(st: &HookState, path: &str) -> Option<String> {
    if st.block_network_files && is_unc(path) {
        return None;
    }
    match eval_drive_with(st, path) {
        DriveRule::Deny | DriveRule::ReadOnly | DriveRule::AllowDirect => None,
        DriveRule::Redirect => translate_to_sandbox(&st.file_root, path),
    }
}

#[inline]
fn is_unc(path: &str) -> bool {
    (path.starts_with(r"\\") && !path.starts_with(r"\\?\") && !path.starts_with(r"\\.\"))
        || path.starts_with("//")
}

/// Format a sandboxed window title with the RustBoxie ` [RB]` suffix (idempotent).
pub fn format_sandboxed_title(title: &str) -> String {
    if title.ends_with(TITLE_SUFFIX) {
        title.to_string()
    } else {
        format!("{title}{TITLE_SUFFIX}")
    }
}

#[no_mangle]
pub extern "C" fn rustboxie_hook_version() -> u32 {
    SBIE_ABI_VERSION
}

#[no_mangle]
pub extern "C" fn rustboxie_hook_init() -> i32 {
    if init_from_env() {
        #[cfg(windows)]
        unsafe {
            win_iat::install_hooks();
        }
        1
    } else {
        0
    }
}

/// Translate a NUL-terminated UTF-16 host path into `dst` (capacity in UTF-16 code units).
/// Returns number of UTF-16 code units written (excluding NUL), or 0 if unchanged / denied.
#[no_mangle]
pub unsafe extern "C" fn rustboxie_hook_translate_path(
    src: *const u16,
    dst: *mut u16,
    dst_cap: usize,
) -> usize {
    if src.is_null() || dst.is_null() || dst_cap == 0 {
        return 0;
    }
    let mut len = 0usize;
    while *src.add(len) != 0 {
        len += 1;
    }
    let input = String::from_utf16_lossy(core::slice::from_raw_parts(src, len));
    let Some(translated) = redirect_path(&input) else {
        return 0;
    };
    let units: Vec<u16> = translated.encode_utf16().collect();
    if units.len() + 1 > dst_cap {
        return 0;
    }
    for (i, &u) in units.iter().enumerate() {
        *dst.add(i) = u;
    }
    *dst.add(units.len()) = 0;
    units.len()
}

/// Append ` [RB]` to a NUL-terminated UTF-16 window title into `dst`.
#[no_mangle]
pub unsafe extern "C" fn rustboxie_hook_format_title(
    src: *const u16,
    dst: *mut u16,
    dst_cap: usize,
) -> usize {
    if src.is_null() || dst.is_null() || dst_cap == 0 {
        return 0;
    }
    let mut len = 0usize;
    while *src.add(len) != 0 {
        len += 1;
    }
    let input = String::from_utf16_lossy(core::slice::from_raw_parts(src, len));
    let out = format_sandboxed_title(&input);
    let units: Vec<u16> = out.encode_utf16().collect();
    if units.len() + 1 > dst_cap {
        return 0;
    }
    for (i, &u) in units.iter().enumerate() {
        *dst.add(i) = u;
    }
    *dst.add(units.len()) = 0;
    units.len()
}

/// Namespace a named Win32 kernel IPC object for the active sandbox box.
#[no_mangle]
pub unsafe extern "C" fn rustboxie_hook_namespace_ipc(
    src: *const u16,
    dst: *mut u16,
    dst_cap: usize,
) -> usize {
    if src.is_null() || dst.is_null() || dst_cap == 0 {
        return 0;
    }
    let Some(st) = state() else {
        return 0;
    };
    if !st.ipc_isolation {
        return 0;
    }
    let mut len = 0usize;
    while *src.add(len) != 0 {
        len += 1;
    }
    let input = String::from_utf16_lossy(core::slice::from_raw_parts(src, len));
    let out = namespace_ipc_name(&st.box_name, &input);
    let units: Vec<u16> = out.encode_utf16().collect();
    if units.len() + 1 > dst_cap {
        return 0;
    }
    for (i, &u) in units.iter().enumerate() {
        *dst.add(i) = u;
    }
    *dst.add(units.len()) = 0;
    units.len()
}

#[no_mangle]
#[allow(non_snake_case, unused_variables)]
pub extern "system" fn DllMain(
    _hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    const DLL_PROCESS_ATTACH: u32 = 1;
    if reason == DLL_PROCESS_ATTACH {
        if init_from_env() {
            #[cfg(windows)]
            unsafe {
                win_iat::install_hooks();
            }
        }
    }
    1
}

#[cfg(windows)]
mod win_iat {
    use super::*;
    use core::ffi::c_void;
    use core::ptr;
    use core::sync::atomic::{AtomicPtr, Ordering};

    type BOOL = i32;
    type DWORD = u32;
    type HANDLE = *mut c_void;
    type LPCWSTR = *const u16;
    type LPVOID = *mut c_void;
    type SIZE_T = usize;

    const PAGE_READWRITE: DWORD = 0x04;
    const GENERIC_WRITE: DWORD = 0x4000_0000;
    const CREATE_NEW: DWORD = 1;
    const CREATE_ALWAYS: DWORD = 2;
    const OPEN_ALWAYS: DWORD = 4;
    const TRUNCATE_EXISTING: DWORD = 5;
    const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;

    const ERROR_ACCESS_DENIED: DWORD = 5;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lpModuleName: LPCWSTR) -> *mut u8;
        fn GetCurrentProcessId() -> DWORD;
        fn SetLastError(dwErrCode: DWORD);
        fn VirtualProtect(
            lpAddress: LPVOID,
            dwSize: SIZE_T,
            flNewProtect: DWORD,
            lpflOldProtect: *mut DWORD,
        ) -> BOOL;
        fn CreateDirectoryW(lpPathName: LPCWSTR, lpSecurityAttributes: LPVOID) -> BOOL;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetWindowThreadProcessId(hwnd: HANDLE, lpdwProcessId: *mut DWORD) -> DWORD;
    }

    type FnCreateFileW = extern "system" fn(
        LPCWSTR,
        DWORD,
        DWORD,
        LPVOID,
        DWORD,
        DWORD,
        HANDLE,
    ) -> HANDLE;
    type FnDeleteFileW = extern "system" fn(LPCWSTR) -> BOOL;
    type FnCreateDirectoryW = extern "system" fn(LPCWSTR, LPVOID) -> BOOL;
    type FnCreateMutexW = extern "system" fn(LPVOID, BOOL, LPCWSTR) -> HANDLE;
    type FnCreateMutexExW = extern "system" fn(LPVOID, LPCWSTR, DWORD, DWORD) -> HANDLE;
    type FnOpenMutexW = extern "system" fn(DWORD, BOOL, LPCWSTR) -> HANDLE;
    type FnCreateEventW = extern "system" fn(LPVOID, BOOL, BOOL, LPCWSTR) -> HANDLE;
    type FnOpenEventW = extern "system" fn(DWORD, BOOL, LPCWSTR) -> HANDLE;
    type FnCreateSemaphoreW = extern "system" fn(LPVOID, i32, i32, LPCWSTR) -> HANDLE;
    type FnOpenSemaphoreW = extern "system" fn(DWORD, BOOL, LPCWSTR) -> HANDLE;
    type FnCreateFileMappingW =
        extern "system" fn(HANDLE, LPVOID, DWORD, DWORD, DWORD, LPCWSTR) -> HANDLE;
    type FnOpenFileMappingW = extern "system" fn(DWORD, BOOL, LPCWSTR) -> HANDLE;
    type FnSetWindowTextW = extern "system" fn(HANDLE, LPCWSTR) -> BOOL;
    type FnFindWindowW = extern "system" fn(LPCWSTR, LPCWSTR) -> HANDLE;
    type FnFindWindowExW = extern "system" fn(HANDLE, HANDLE, LPCWSTR, LPCWSTR) -> HANDLE;

    static ORIG_CREATE_FILE_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_DELETE_FILE_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_CREATE_DIR_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_CREATE_MUTEX_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_CREATE_MUTEX_EX_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_OPEN_MUTEX_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_CREATE_EVENT_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_OPEN_EVENT_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_CREATE_SEM_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_OPEN_SEM_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_CREATE_FMAP_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_OPEN_FMAP_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_SET_WINDOW_TEXT_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_FIND_WINDOW_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_FIND_WINDOW_EX_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

    unsafe fn maybe_namespace_name(name: LPCWSTR) -> Option<Vec<u16>> {
        if name.is_null() {
            return None;
        }
        let st = state()?;
        if !st.ipc_isolation {
            return None;
        }
        let raw = wide_to_string(name);
        if raw.is_empty() {
            return None;
        }
        Some(to_wide_nul(&namespace_ipc_name(&st.box_name, &raw)))
    }

    unsafe fn window_belongs_to_self(hwnd: HANDLE) -> bool {
        if hwnd.is_null() {
            return false;
        }
        let mut owner_pid: DWORD = 0;
        GetWindowThreadProcessId(hwnd, &mut owner_pid);
        owner_pid == GetCurrentProcessId()
    }

    unsafe fn wide_to_string(ptr: LPCWSTR) -> String {
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(core::slice::from_raw_parts(ptr, len))
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    unsafe fn ensure_parent_dirs(full_path: &str) {
        if let Some(idx) = full_path.rfind(['\\', '/']) {
            let parent = &full_path[..idx];
            if parent.len() <= 3 {
                return;
            }
            ensure_parent_dirs(parent);
            let pw = to_wide_nul(parent);
            let _ = CreateDirectoryW(pw.as_ptr(), ptr::null_mut());
        }
    }

    extern "system" fn hook_create_file_w(
        filename: LPCWSTR,
        access: DWORD,
        share: DWORD,
        sa: LPVOID,
        disposition: DWORD,
        flags: DWORD,
        template: HANDLE,
    ) -> HANDLE {
        let orig_ptr = ORIG_CREATE_FILE_W.load(Ordering::Acquire);
        if orig_ptr.is_null() || filename.is_null() {
            return INVALID_HANDLE_VALUE;
        }
        let orig: FnCreateFileW = unsafe { core::mem::transmute(orig_ptr) };

        let wants_write = (access & GENERIC_WRITE) != 0
            || disposition == CREATE_NEW
            || disposition == CREATE_ALWAYS
            || disposition == OPEN_ALWAYS
            || disposition == TRUNCATE_EXISTING;

        let path = unsafe { wide_to_string(filename) };
        if let Some(st) = state() {
            if st.block_network_files && is_unc(&path) {
                unsafe { SetLastError(ERROR_ACCESS_DENIED) };
                return INVALID_HANDLE_VALUE;
            }
            match eval_drive_with(st, &path) {
                DriveRule::Deny => {
                    unsafe { SetLastError(ERROR_ACCESS_DENIED) };
                    return INVALID_HANDLE_VALUE;
                }
                DriveRule::ReadOnly if wants_write => {
                    unsafe { SetLastError(ERROR_ACCESS_DENIED) };
                    return INVALID_HANDLE_VALUE;
                }
                DriveRule::AllowDirect | DriveRule::ReadOnly => {
                    return orig(filename, access, share, sa, disposition, flags, template);
                }
                DriveRule::Redirect => {
                    if wants_write {
                        if let Some(boxed) = translate_to_sandbox(&st.file_root, &path) {
                            unsafe { ensure_parent_dirs(&boxed) };
                            let bw = to_wide_nul(&boxed);
                            return orig(bw.as_ptr(), access, share, sa, disposition, flags, template);
                        }
                    }
                }
            }
        }
        orig(filename, access, share, sa, disposition, flags, template)
    }

    extern "system" fn hook_delete_file_w(filename: LPCWSTR) -> BOOL {
        let orig_ptr = ORIG_DELETE_FILE_W.load(Ordering::Acquire);
        if orig_ptr.is_null() || filename.is_null() {
            return 0;
        }
        let orig: FnDeleteFileW = unsafe { core::mem::transmute(orig_ptr) };
        let path = unsafe { wide_to_string(filename) };
        if let Some(st) = state() {
            match eval_drive_with(st, &path) {
                DriveRule::Deny | DriveRule::ReadOnly => {
                    unsafe { SetLastError(ERROR_ACCESS_DENIED) };
                    return 0;
                }
                DriveRule::AllowDirect => return orig(filename),
                DriveRule::Redirect => {
                    if let Some(boxed) = translate_to_sandbox(&st.file_root, &path) {
                        let bw = to_wide_nul(&boxed);
                        return orig(bw.as_ptr());
                    }
                }
            }
        }
        orig(filename)
    }

    extern "system" fn hook_create_directory_w(path_ptr: LPCWSTR, sa: LPVOID) -> BOOL {
        let orig_ptr = ORIG_CREATE_DIR_W.load(Ordering::Acquire);
        if orig_ptr.is_null() || path_ptr.is_null() {
            return 0;
        }
        let orig: FnCreateDirectoryW = unsafe { core::mem::transmute(orig_ptr) };
        let path = unsafe { wide_to_string(path_ptr) };
        if let Some(st) = state() {
            match eval_drive_with(st, &path) {
                DriveRule::Deny | DriveRule::ReadOnly => {
                    unsafe { SetLastError(ERROR_ACCESS_DENIED) };
                    return 0;
                }
                DriveRule::AllowDirect => return orig(path_ptr, sa),
                DriveRule::Redirect => {
                    if let Some(boxed) = translate_to_sandbox(&st.file_root, &path) {
                        unsafe { ensure_parent_dirs(&boxed) };
                        let bw = to_wide_nul(&boxed);
                        return orig(bw.as_ptr(), sa);
                    }
                }
            }
        }
        orig(path_ptr, sa)
    }

    extern "system" fn hook_set_window_text_w(hwnd: HANDLE, text_ptr: LPCWSTR) -> BOOL {
        let orig_ptr = ORIG_SET_WINDOW_TEXT_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return 0;
        }
        let orig: FnSetWindowTextW = unsafe { core::mem::transmute(orig_ptr) };
        if text_ptr.is_null() {
            return orig(hwnd, text_ptr);
        }
        let text = unsafe { wide_to_string(text_ptr) };
        let marked = format_sandboxed_title(&text);
        let mw = to_wide_nul(&marked);
        orig(hwnd, mw.as_ptr())
    }

    extern "system" fn hook_create_mutex_w(sa: LPVOID, initial: BOOL, name: LPCWSTR) -> HANDLE {
        let orig_ptr = ORIG_CREATE_MUTEX_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnCreateMutexW = unsafe { core::mem::transmute(orig_ptr) };
        if let Some(ns) = unsafe { maybe_namespace_name(name) } {
            return orig(sa, initial, ns.as_ptr());
        }
        orig(sa, initial, name)
    }

    extern "system" fn hook_create_mutex_ex_w(
        sa: LPVOID,
        name: LPCWSTR,
        flags: DWORD,
        access: DWORD,
    ) -> HANDLE {
        let orig_ptr = ORIG_CREATE_MUTEX_EX_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnCreateMutexExW = unsafe { core::mem::transmute(orig_ptr) };
        if let Some(ns) = unsafe { maybe_namespace_name(name) } {
            return orig(sa, ns.as_ptr(), flags, access);
        }
        orig(sa, name, flags, access)
    }

    extern "system" fn hook_open_mutex_w(access: DWORD, inherit: BOOL, name: LPCWSTR) -> HANDLE {
        let orig_ptr = ORIG_OPEN_MUTEX_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnOpenMutexW = unsafe { core::mem::transmute(orig_ptr) };
        if let Some(ns) = unsafe { maybe_namespace_name(name) } {
            return orig(access, inherit, ns.as_ptr());
        }
        orig(access, inherit, name)
    }

    extern "system" fn hook_create_event_w(
        sa: LPVOID,
        manual_reset: BOOL,
        initial_state: BOOL,
        name: LPCWSTR,
    ) -> HANDLE {
        let orig_ptr = ORIG_CREATE_EVENT_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnCreateEventW = unsafe { core::mem::transmute(orig_ptr) };
        if let Some(ns) = unsafe { maybe_namespace_name(name) } {
            return orig(sa, manual_reset, initial_state, ns.as_ptr());
        }
        orig(sa, manual_reset, initial_state, name)
    }

    extern "system" fn hook_open_event_w(access: DWORD, inherit: BOOL, name: LPCWSTR) -> HANDLE {
        let orig_ptr = ORIG_OPEN_EVENT_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnOpenEventW = unsafe { core::mem::transmute(orig_ptr) };
        if let Some(ns) = unsafe { maybe_namespace_name(name) } {
            return orig(access, inherit, ns.as_ptr());
        }
        orig(access, inherit, name)
    }

    extern "system" fn hook_create_semaphore_w(
        sa: LPVOID,
        initial: i32,
        max_count: i32,
        name: LPCWSTR,
    ) -> HANDLE {
        let orig_ptr = ORIG_CREATE_SEM_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnCreateSemaphoreW = unsafe { core::mem::transmute(orig_ptr) };
        if let Some(ns) = unsafe { maybe_namespace_name(name) } {
            return orig(sa, initial, max_count, ns.as_ptr());
        }
        orig(sa, initial, max_count, name)
    }

    extern "system" fn hook_open_semaphore_w(
        access: DWORD,
        inherit: BOOL,
        name: LPCWSTR,
    ) -> HANDLE {
        let orig_ptr = ORIG_OPEN_SEM_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnOpenSemaphoreW = unsafe { core::mem::transmute(orig_ptr) };
        if let Some(ns) = unsafe { maybe_namespace_name(name) } {
            return orig(access, inherit, ns.as_ptr());
        }
        orig(access, inherit, name)
    }

    extern "system" fn hook_create_file_mapping_w(
        file: HANDLE,
        sa: LPVOID,
        protect: DWORD,
        max_high: DWORD,
        max_low: DWORD,
        name: LPCWSTR,
    ) -> HANDLE {
        let orig_ptr = ORIG_CREATE_FMAP_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnCreateFileMappingW = unsafe { core::mem::transmute(orig_ptr) };
        if let Some(ns) = unsafe { maybe_namespace_name(name) } {
            return orig(file, sa, protect, max_high, max_low, ns.as_ptr());
        }
        orig(file, sa, protect, max_high, max_low, name)
    }

    extern "system" fn hook_open_file_mapping_w(
        access: DWORD,
        inherit: BOOL,
        name: LPCWSTR,
    ) -> HANDLE {
        let orig_ptr = ORIG_OPEN_FMAP_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnOpenFileMappingW = unsafe { core::mem::transmute(orig_ptr) };
        if let Some(ns) = unsafe { maybe_namespace_name(name) } {
            return orig(access, inherit, ns.as_ptr());
        }
        orig(access, inherit, name)
    }

    extern "system" fn hook_find_window_w(class_name: LPCWSTR, window_name: LPCWSTR) -> HANDLE {
        let orig_ptr = ORIG_FIND_WINDOW_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnFindWindowW = unsafe { core::mem::transmute(orig_ptr) };
        let hwnd = orig(class_name, window_name);
        if let Some(st) = state() {
            if st.ipc_isolation && !hwnd.is_null() && unsafe { !window_belongs_to_self(hwnd) } {
                return ptr::null_mut();
            }
        }
        hwnd
    }

    extern "system" fn hook_find_window_ex_w(
        parent: HANDLE,
        child_after: HANDLE,
        class_name: LPCWSTR,
        window_name: LPCWSTR,
    ) -> HANDLE {
        let orig_ptr = ORIG_FIND_WINDOW_EX_W.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return ptr::null_mut();
        }
        let orig: FnFindWindowExW = unsafe { core::mem::transmute(orig_ptr) };
        let isolate = parent.is_null() && state().map(|s| s.ipc_isolation).unwrap_or(false);
        if !isolate {
            return orig(parent, child_after, class_name, window_name);
        }
        let mut cursor = child_after;
        for _ in 0..256 {
            let hwnd = orig(parent, cursor, class_name, window_name);
            if hwnd.is_null() {
                return ptr::null_mut();
            }
            if unsafe { window_belongs_to_self(hwnd) } {
                return hwnd;
            }
            cursor = hwnd;
        }
        ptr::null_mut()
    }

    /// Minimal PE64 IAT patcher targeting the host executable module.
    #[repr(C)]
    struct ImageImportDescriptor {
        original_first_thunk: u32,
        time_date_stamp: u32,
        forwarder_chain: u32,
        name: u32,
        first_thunk: u32,
    }

    fn dll_matches_target(dll_name: &str, target_dll: &str) -> bool {
        if dll_name.eq_ignore_ascii_case(target_dll) {
            return true;
        }
        // Modern Windows binaries frequently import kernel32 functions via kernelbase or API sets.
        if target_dll.eq_ignore_ascii_case("kernel32.dll") {
            let lower = dll_name.to_ascii_lowercase();
            return lower == "kernelbase.dll" || lower.starts_with("api-ms-win-core-");
        }
        false
    }

    unsafe fn patch_iat_entry(
        base: *mut u8,
        target_dll: &str,
        target_fn: &str,
        detour: *mut c_void,
        saved_slot: &AtomicPtr<c_void>,
    ) {
        if base.is_null() {
            return;
        }
        // DOS magic "MZ"
        if u16::from_le_bytes([*base, *base.add(1)]) != 0x5A4D {
            return;
        }
        let e_lfanew = u32::from_le_bytes([
            *base.add(0x3C),
            *base.add(0x3D),
            *base.add(0x3E),
            *base.add(0x3F),
        ]) as usize;
        let nt = base.add(e_lfanew);
        // PE signature "PE\0\0"
        if u32::from_le_bytes([*nt, *nt.add(1), *nt.add(2), *nt.add(3)]) != 0x0000_4550 {
            return;
        }
        let opt = nt.add(24);
        // PE32+ magic = 0x20B
        if u16::from_le_bytes([*opt, *opt.add(1)]) != 0x020B {
            return;
        }
        // Import directory RVA is DataDirectory[1] at offset 112 + 8 = 120 in PE32+ optional header.
        let import_rva = u32::from_le_bytes([
            *opt.add(120),
            *opt.add(121),
            *opt.add(122),
            *opt.add(123),
        ]) as usize;
        if import_rva == 0 {
            return;
        }

        let mut desc = base.add(import_rva) as *const ImageImportDescriptor;
        while (*desc).name != 0 {
            let dll_name_ptr = base.add((*desc).name as usize) as *const u8;
            let dll_name = cstr_to_str(dll_name_ptr);
            if dll_matches_target(dll_name, target_dll) {
                let oft = if (*desc).original_first_thunk != 0 {
                    (*desc).original_first_thunk
                } else {
                    (*desc).first_thunk
                };
                let mut orig_thunk = base.add(oft as usize) as *const u64;
                let mut iat_thunk = base.add((*desc).first_thunk as usize) as *mut u64;
                while *orig_thunk != 0 {
                    let val = *orig_thunk;
                    // Skip ordinal imports (high bit set).
                    if (val & (1u64 << 63)) == 0 {
                        let name_ptr = base.add(val as usize + 2) as *const u8;
                        let fn_name = cstr_to_str(name_ptr);
                        if fn_name == target_fn {
                            let mut old_prot: DWORD = 0;
                            if VirtualProtect(
                                iat_thunk as LPVOID,
                                core::mem::size_of::<u64>(),
                                PAGE_READWRITE,
                                &mut old_prot,
                            ) != 0
                            {
                                let original = *iat_thunk as *mut c_void;
                                if original != detour {
                                    let _ = saved_slot.compare_exchange(
                                        ptr::null_mut(),
                                        original,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    );
                                    *iat_thunk = detour as u64;
                                }
                                VirtualProtect(
                                    iat_thunk as LPVOID,
                                    core::mem::size_of::<u64>(),
                                    old_prot,
                                    &mut old_prot,
                                );
                            }
                            break;
                        }
                    }
                    orig_thunk = orig_thunk.add(1);
                    iat_thunk = iat_thunk.add(1);
                }
            }
            desc = desc.add(1);
        }
    }

    unsafe fn cstr_to_str<'a>(p: *const u8) -> &'a str {
        let mut len = 0usize;
        while *p.add(len) != 0 {
            len += 1;
        }
        core::str::from_utf8(core::slice::from_raw_parts(p, len)).unwrap_or("")
    }

    pub unsafe fn install_hooks() {
        let base = GetModuleHandleW(ptr::null());
        // File & directory copy-on-write + hard-drive rules
        patch_iat_entry(base, "kernel32.dll", "CreateFileW", hook_create_file_w as *mut c_void, &ORIG_CREATE_FILE_W);
        patch_iat_entry(base, "kernel32.dll", "DeleteFileW", hook_delete_file_w as *mut c_void, &ORIG_DELETE_FILE_W);
        patch_iat_entry(base, "kernel32.dll", "CreateDirectoryW", hook_create_directory_w as *mut c_void, &ORIG_CREATE_DIR_W);
        // Single-instance IPC isolation (lets the same app run in different boxes simultaneously)
        patch_iat_entry(base, "kernel32.dll", "CreateMutexW", hook_create_mutex_w as *mut c_void, &ORIG_CREATE_MUTEX_W);
        patch_iat_entry(base, "kernel32.dll", "CreateMutexExW", hook_create_mutex_ex_w as *mut c_void, &ORIG_CREATE_MUTEX_EX_W);
        patch_iat_entry(base, "kernel32.dll", "OpenMutexW", hook_open_mutex_w as *mut c_void, &ORIG_OPEN_MUTEX_W);
        patch_iat_entry(base, "kernel32.dll", "CreateEventW", hook_create_event_w as *mut c_void, &ORIG_CREATE_EVENT_W);
        patch_iat_entry(base, "kernel32.dll", "OpenEventW", hook_open_event_w as *mut c_void, &ORIG_OPEN_EVENT_W);
        patch_iat_entry(base, "kernel32.dll", "CreateSemaphoreW", hook_create_semaphore_w as *mut c_void, &ORIG_CREATE_SEM_W);
        patch_iat_entry(base, "kernel32.dll", "OpenSemaphoreW", hook_open_semaphore_w as *mut c_void, &ORIG_OPEN_SEM_W);
        patch_iat_entry(base, "kernel32.dll", "CreateFileMappingW", hook_create_file_mapping_w as *mut c_void, &ORIG_CREATE_FMAP_W);
        patch_iat_entry(base, "kernel32.dll", "OpenFileMappingW", hook_open_file_mapping_w as *mut c_void, &ORIG_OPEN_FMAP_W);
        // Window marker + single-instance window-lookup isolation
        patch_iat_entry(base, "user32.dll", "SetWindowTextW", hook_set_window_text_w as *mut c_void, &ORIG_SET_WINDOW_TEXT_W);
        patch_iat_entry(base, "user32.dll", "FindWindowW", hook_find_window_w as *mut c_void, &ORIG_FIND_WINDOW_W);
        patch_iat_entry(base, "user32.dll", "FindWindowExW", hook_find_window_ex_w as *mut c_void, &ORIG_FIND_WINDOW_EX_W);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_suffix_is_idempotent() {
        assert_eq!(format_sandboxed_title("Notepad"), "Notepad [RB]");
        assert_eq!(format_sandboxed_title("Notepad [RB]"), "Notepad [RB]");
    }

    #[test]
    fn namespaces_ipc_names_per_box_for_multi_instance() {
        let a = namespace_ipc_name("BoxA", r"Global\MyAppSingleInstance");
        let b = namespace_ipc_name("BoxB", r"Global\MyAppSingleInstance");
        assert_eq!(a, r"Local\RB_BoxA_MyAppSingleInstance");
        assert_eq!(b, r"Local\RB_BoxB_MyAppSingleInstance");
        assert_ne!(a, b);
        assert_eq!(namespace_ipc_name("BoxA", &a), a);
        assert_eq!(
            namespace_ipc_name("BoxA", r"Session\1\Foo\Bar"),
            r"Local\RB_BoxA_Foo_Bar"
        );
        assert_eq!(namespace_ipc_name("BoxA", ""), "");
    }

    #[test]
    fn redirect_respects_unc_blocking() {
        let st = HookState {
            box_name: "Test".into(),
            file_root: r"C:\RustBoxie\u\Test".into(),
            block_network_files: true,
            ipc_isolation: true,
            allow_hard_drives: false,
            all_read_drives: false,
            all_closed_drives: false,
            open_drives: vec![b'D'],
            read_drives: vec![b'E'],
            closed_drives: vec![b'F'],
        };
        assert_eq!(
            redirect_path_with(&st, r"C:\Temp\a.txt").as_deref(),
            Some(r"C:\RustBoxie\u\Test\drive\C\Temp\a.txt")
        );
        assert_eq!(eval_drive_with(&st, r"D:\Games\save.bin"), DriveRule::AllowDirect);
        assert_eq!(redirect_path_with(&st, r"D:\Games\save.bin"), None);
        assert_eq!(eval_drive_with(&st, r"E:\Archive\doc.pdf"), DriveRule::ReadOnly);
        assert_eq!(eval_drive_with(&st, r"F:\Private\db"), DriveRule::Deny);
        assert_eq!(redirect_path_with(&st, r"\\server\share\a.txt"), None);
    }
}
