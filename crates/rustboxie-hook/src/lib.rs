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
//! - `user32.dll!SetWindowTextW` (appends ` [RB]` RustBoxie marker to window titles)

use core::ffi::c_void;
use std::env;
use std::sync::OnceLock;

use rustboxie_core::path_xlat::translate_to_sandbox;
use rustboxie_proto::{SBIE_ABI_VERSION, TITLE_SUFFIX};

struct HookState {
    #[allow(dead_code)]
    box_name: String,
    file_root: String,
    block_network_files: bool,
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
        allow_hard_drives: allow_hard_drives || open_all,
        all_read_drives,
        all_closed_drives,
        open_drives,
        read_drives,
        closed_drives,
    });
    true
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
        fn SetLastError(dwErrCode: DWORD);
        fn VirtualProtect(
            lpAddress: LPVOID,
            dwSize: SIZE_T,
            flNewProtect: DWORD,
            lpflOldProtect: *mut DWORD,
        ) -> BOOL;
        fn CreateDirectoryW(lpPathName: LPCWSTR, lpSecurityAttributes: LPVOID) -> BOOL;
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
    type FnSetWindowTextW = extern "system" fn(HANDLE, LPCWSTR) -> BOOL;

    static ORIG_CREATE_FILE_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_DELETE_FILE_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_CREATE_DIR_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static ORIG_SET_WINDOW_TEXT_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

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

    /// Minimal PE64 IAT patcher targeting the host executable module.
    #[repr(C)]
    struct ImageImportDescriptor {
        original_first_thunk: u32,
        time_date_stamp: u32,
        forwarder_chain: u32,
        name: u32,
        first_thunk: u32,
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
            if dll_name.eq_ignore_ascii_case(target_dll) {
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
                                saved_slot.store(original, Ordering::Release);
                                *iat_thunk = detour as u64;
                                VirtualProtect(
                                    iat_thunk as LPVOID,
                                    core::mem::size_of::<u64>(),
                                    old_prot,
                                    &mut old_prot,
                                );
                            }
                            return;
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
        patch_iat_entry(
            base,
            "kernel32.dll",
            "CreateFileW",
            hook_create_file_w as *mut c_void,
            &ORIG_CREATE_FILE_W,
        );
        patch_iat_entry(
            base,
            "kernel32.dll",
            "DeleteFileW",
            hook_delete_file_w as *mut c_void,
            &ORIG_DELETE_FILE_W,
        );
        patch_iat_entry(
            base,
            "kernel32.dll",
            "CreateDirectoryW",
            hook_create_directory_w as *mut c_void,
            &ORIG_CREATE_DIR_W,
        );
        patch_iat_entry(
            base,
            "user32.dll",
            "SetWindowTextW",
            hook_set_window_text_w as *mut c_void,
            &ORIG_SET_WINDOW_TEXT_W,
        );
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
    fn redirect_respects_unc_blocking() {
        let st = HookState {
            box_name: "Test".into(),
            file_root: r"C:\RustBoxie\u\Test".into(),
            block_network_files: true,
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
