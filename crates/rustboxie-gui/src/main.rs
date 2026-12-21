//! Ultra-compact native Win32 GUI Manager (`rustboxie_gui.exe`).
//!
//! Built directly on Win32 controls (zero Qt, zero WebView2, zero external crates):
//! - Sandbox list with live state, size, file count, active processes, and flags
//! - Action bar: Run, New Box, New Isolated, Snapshot, Recover, Kill All, Delete, Edit INI, Refresh
//! - System tray icon with double-click restore and context menu
//! - Live status bar reporting box count, tracked processes, and `SbieDrv.sys` status

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    println!("rustboxie_gui requires Windows (native Win32 UI). Use 'rustboxie' CLI on Linux.");
}

#[cfg(windows)]
fn main() {
    unsafe {
        win_ui::run();
    }
}

#[cfg(windows)]
mod win_ui {
    #![allow(non_snake_case, non_camel_case_types, dead_code)]

    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr;
    use std::cell::RefCell;

    use rustboxie_core::windows::ffi::{to_wide_nul, GetLastError, GetModuleHandleW};
    use rustboxie_core::{recovery, BoxManager, RunOptions};
    use rustboxie_proto::RUSTBOXIE_VERSION;

    type HWND = *mut c_void;
    type HINSTANCE = *mut c_void;
    type HMENU = *mut c_void;
    type HICON = *mut c_void;
    type HCURSOR = *mut c_void;
    type HBRUSH = *mut c_void;
    type HFONT = *mut c_void;
    type WPARAM = usize;
    type LPARAM = isize;
    type LRESULT = isize;
    type BOOL = i32;
    type DWORD = u32;
    type UINT = u32;
    type WORD = u16;
    type LPCWSTR = *const u16;
    type LPWSTR = *mut u16;

    const WS_OVERLAPPEDWINDOW: DWORD = 0x00CF_0000;
    const WS_VISIBLE: DWORD = 0x1000_0000;
    const WS_CHILD: DWORD = 0x4000_0000;
    const WS_BORDER: DWORD = 0x0080_0000;
    const WS_VSCROLL: DWORD = 0x0020_0000;
    const LBS_NOTIFY: DWORD = 0x0001;
    const LBS_NOINTEGRALHEIGHT: DWORD = 0x0100;
    const BS_PUSHBUTTON: DWORD = 0x0000_0000;
    const SS_LEFT: DWORD = 0x0000_0000;
    const WS_EX_CLIENTEDGE: DWORD = 0x0000_0200;

    const WM_CREATE: UINT = 0x0001;
    const WM_DESTROY: UINT = 0x0002;
    const WM_SIZE: UINT = 0x0005;
    const WM_CLOSE: UINT = 0x0010;
    const WM_SETFONT: UINT = 0x0030;
    const WM_COMMAND: UINT = 0x0111;
    const WM_USER: UINT = 0x0400;
    const WM_TRAY: UINT = WM_USER + 100;
    const WM_LBUTTONDBLCLK: LPARAM = 0x0203;
    const WM_RBUTTONUP: LPARAM = 0x0205;

    const LB_ADDSTRING: UINT = 0x0180;
    const LB_RESETCONTENT: UINT = 0x0184;
    const LB_GETCURSEL: UINT = 0x0188;
    const LB_SETCURSEL: UINT = 0x0186;
    const LBN_DBLCLK: WORD = 2;

    const SW_SHOW: i32 = 5;
    const SW_HIDE: i32 = 0;
    const SW_RESTORE: i32 = 9;
    const CW_USEDEFAULT: i32 = 0x8000_0000u32 as i32;
    const COLOR_WINDOW: isize = 5;
    const IDC_ARROW: LPCWSTR = 32512 as LPCWSTR;
    const IDI_APPLICATION: LPCWSTR = 32512 as LPCWSTR;
    const MB_OK: UINT = 0x0000_0000;
    const MB_ICONINFORMATION: UINT = 0x0000_0040;
    const MB_ICONWARNING: UINT = 0x0000_0030;
    const MB_YESNO: UINT = 0x0000_0004;
    const IDYES: i32 = 6;

    const NIM_ADD: DWORD = 0x0000_0000;
    const NIM_DELETE: DWORD = 0x0000_0002;
    const NIF_MESSAGE: UINT = 0x0000_0001;
    const NIF_ICON: UINT = 0x0000_0002;
    const NIF_TIP: UINT = 0x0000_0004;
    const MF_STRING: UINT = 0x0000;
    const MF_SEPARATOR: UINT = 0x0800;
    const TPM_RIGHTBUTTON: UINT = 0x0002;
    const OFN_FILEMUSTEXIST: DWORD = 0x0000_1000;
    const OFN_PATHMUSTEXIST: DWORD = 0x0000_0800;

    // Control / Menu IDs
    const ID_LISTBOX: usize = 1001;
    const ID_BTN_RUN: usize = 1010;
    const ID_BTN_NEW: usize = 1011;
    const ID_BTN_NEW_ISO: usize = 1012;
    const ID_BTN_SNAP: usize = 1013;
    const ID_BTN_RECOVER: usize = 1014;
    const ID_BTN_KILL: usize = 1015;
    const ID_BTN_DELETE: usize = 1016;
    const ID_BTN_INI: usize = 1017;
    const ID_BTN_REFRESH: usize = 1018;
    const ID_TRAY_OPEN: usize = 2001;
    const ID_TRAY_RUN: usize = 2002;
    const ID_TRAY_EXIT: usize = 2003;

    #[repr(C)]
    struct WNDCLASSEXW {
        cbSize: UINT,
        style: UINT,
        lpfnWndProc: extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT,
        cbClsExtra: i32,
        cbWndExtra: i32,
        hInstance: HINSTANCE,
        hIcon: HICON,
        hCursor: HCURSOR,
        hbrBackground: HBRUSH,
        lpszMenuName: LPCWSTR,
        lpszClassName: LPCWSTR,
        hIconSm: HICON,
    }

    #[repr(C)]
    #[derive(Default)]
    struct POINT {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct RECT {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct MSG {
        hwnd: HWND,
        message: UINT,
        wParam: WPARAM,
        lParam: LPARAM,
        time: DWORD,
        pt: POINT,
    }

    #[repr(C)]
    struct NOTIFYICONDATAW {
        cbSize: DWORD,
        hWnd: HWND,
        uID: UINT,
        uFlags: UINT,
        uCallbackMessage: UINT,
        hIcon: HICON,
        szTip: [u16; 128],
        dwState: DWORD,
        dwStateMask: DWORD,
        szInfo: [u16; 256],
        uVersion: UINT,
        szInfoTitle: [u16; 64],
        dwInfoFlags: DWORD,
        guidItem: [u8; 16],
        hBalloonIcon: HICON,
    }

    #[repr(C)]
    struct OPENFILENAMEW {
        lStructSize: DWORD,
        hwndOwner: HWND,
        hInstance: HINSTANCE,
        lpstrFilter: LPCWSTR,
        lpstrCustomFilter: LPWSTR,
        nMaxCustFilter: DWORD,
        nFilterIndex: DWORD,
        lpstrFile: LPWSTR,
        nMaxFile: DWORD,
        lpstrFileTitle: LPWSTR,
        nMaxFileTitle: DWORD,
        lpstrInitialDir: LPCWSTR,
        lpstrTitle: LPCWSTR,
        Flags: DWORD,
        nFileOffset: WORD,
        nFileExtension: WORD,
        lpstrDefExt: LPCWSTR,
        lCustData: LPARAM,
        lpfnHook: *mut c_void,
        lpTemplateName: LPCWSTR,
        pvReserved: *mut c_void,
        dwReserved: DWORD,
        FlagsEx: DWORD,
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> WORD;
        fn CreateWindowExW(
            dwExStyle: DWORD,
            lpClassName: LPCWSTR,
            lpWindowName: LPCWSTR,
            dwStyle: DWORD,
            x: i32,
            y: i32,
            nWidth: i32,
            nHeight: i32,
            hWndParent: HWND,
            hMenu: HMENU,
            hInstance: HINSTANCE,
            lpParam: *mut c_void,
        ) -> HWND;
        fn DefWindowProcW(hwnd: HWND, msg: UINT, wp: WPARAM, lp: LPARAM) -> LRESULT;
        fn ShowWindow(hwnd: HWND, nCmdShow: i32) -> BOOL;
        fn UpdateWindow(hwnd: HWND) -> BOOL;
        fn GetMessageW(lpMsg: *mut MSG, hwnd: HWND, min: UINT, max: UINT) -> BOOL;
        fn TranslateMessage(lpMsg: *const MSG) -> BOOL;
        fn DispatchMessageW(lpMsg: *const MSG) -> LRESULT;
        fn PostQuitMessage(nExitCode: i32);
        fn SendMessageW(hwnd: HWND, msg: UINT, wp: WPARAM, lp: LPARAM) -> LRESULT;
        fn SetWindowTextW(hwnd: HWND, lpString: LPCWSTR) -> BOOL;
        fn GetClientRect(hwnd: HWND, lpRect: *mut RECT) -> BOOL;
        fn MoveWindow(hwnd: HWND, x: i32, y: i32, w: i32, h: i32, repaint: BOOL) -> BOOL;
        fn MessageBoxW(hwnd: HWND, text: LPCWSTR, caption: LPCWSTR, utype: UINT) -> i32;
        fn LoadCursorW(hInst: HINSTANCE, lpCursorName: LPCWSTR) -> HCURSOR;
        fn LoadIconW(hInst: HINSTANCE, lpIconName: LPCWSTR) -> HICON;
        fn CreatePopupMenu() -> HMENU;
        fn AppendMenuW(hMenu: HMENU, uFlags: UINT, uIDNewItem: usize, lpNewItem: LPCWSTR) -> BOOL;
        fn TrackPopupMenu(
            hMenu: HMENU,
            uFlags: UINT,
            x: i32,
            y: i32,
            nReserved: i32,
            hwnd: HWND,
            prcRect: *const RECT,
        ) -> BOOL;
        fn DestroyMenu(hMenu: HMENU) -> BOOL;
        fn SetForegroundWindow(hwnd: HWND) -> BOOL;
        fn GetCursorPos(lpPoint: *mut POINT) -> BOOL;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateFontW(
            cHeight: i32,
            cWidth: i32,
            cEscapement: i32,
            cOrientation: i32,
            cWeight: i32,
            bItalic: DWORD,
            bUnderline: DWORD,
            bStrikeOut: DWORD,
            iCharSet: DWORD,
            iOutPrecision: DWORD,
            iClipPrecision: DWORD,
            iQuality: DWORD,
            iPitchAndFamily: DWORD,
            pszFaceName: LPCWSTR,
        ) -> HFONT;
        fn DeleteObject(ho: *mut c_void) -> BOOL;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(dwMessage: DWORD, lpData: *const NOTIFYICONDATAW) -> BOOL;
        fn ShellExecuteW(
            hwnd: HWND,
            lpOperation: LPCWSTR,
            lpFile: LPCWSTR,
            lpParameters: LPCWSTR,
            lpDirectory: LPCWSTR,
            nShowCmd: i32,
        ) -> isize;
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut OPENFILENAMEW) -> BOOL;
    }

    struct UiState {
        list: HWND,
        status: HWND,
        buttons: Vec<HWND>,
        font_ui: HFONT,
        font_mono: HFONT,
        box_names: Vec<String>,
        tray_added: bool,
    }

    thread_local! {
        static UI: RefCell<Option<UiState>> = const { RefCell::new(None) };
    }

    unsafe fn msg_box(hwnd: HWND, title: &str, body: &str, flags: UINT) -> i32 {
        let tw = to_wide_nul(title);
        let bw = to_wide_nul(body);
        MessageBoxW(hwnd, bw.as_ptr(), tw.as_ptr(), flags)
    }

    unsafe fn selected_box() -> Option<String> {
        UI.with(|cell| {
            let guard = cell.borrow();
            let ui = guard.as_ref()?;
            let sel = SendMessageW(ui.list, LB_GETCURSEL, 0, 0);
            if sel < 0 {
                return None;
            }
            ui.box_names.get(sel as usize).cloned()
        })
    }

    unsafe fn refresh_list() {
        let Ok(mgr) = BoxManager::open(None) else {
            return;
        };
        let boxes = mgr.list_boxes();
        let total_procs = mgr.state().load().len();
        let drv_label = if rustboxie_core::windows::driver::DriverClient::open().is_ok() {
            "SbieDrv: running"
        } else {
            "SbieDrv: not running (user-mode isolation)"
        };

        UI.with(|cell| {
            let mut guard = cell.borrow_mut();
            let Some(ui) = guard.as_mut() else {
                return;
            };
            SendMessageW(ui.list, LB_RESETCONTENT, 0, 0);
            ui.box_names.clear();
            for b in &boxes {
                let mut flags = Vec::new();
                if b.auto_delete {
                    flags.push("auto-del");
                }
                if b.drop_admin_rights {
                    flags.push("no-admin");
                }
                if b.privacy_mode {
                    flags.push("privacy");
                }
                if b.app_compartment {
                    flags.push("appcontainer");
                }
                if b.block_network_files {
                    flags.push("no-unc");
                }
                let kb = b.total_bytes / 1024;
                let line = format!(
                    "{:<18} {:<5} {:>7} KB  {:>5} files  {:>3} procs  {}",
                    b.name,
                    if b.enabled { "ON" } else { "OFF" },
                    kb,
                    b.file_count,
                    b.process_count,
                    flags.join(",")
                );
                let lw = to_wide_nul(&line);
                SendMessageW(ui.list, LB_ADDSTRING, 0, lw.as_ptr() as LPARAM);
                ui.box_names.push(b.name.clone());
            }
            if !ui.box_names.is_empty() {
                SendMessageW(ui.list, LB_SETCURSEL, 0, 0);
            }
            let status_text = format!(
                "  RustBoxie v{RUSTBOXIE_VERSION}  |  {} sandbox(es)  |  {} tracked proc(s)  |  {drv_label}",
                boxes.len(),
                total_procs
            );
            let sw = to_wide_nul(&status_text);
            SetWindowTextW(ui.status, sw.as_ptr());
        });
    }

    unsafe fn launch_picker_for_box(hwnd: HWND, box_name: &str) {
        let mut file_buf = [0u16; 1024];
        let filter = to_wide_nul("Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0\0");
        let title = to_wide_nul(&format!("Run program inside sandbox '{box_name}'"));
        let mut ofn: OPENFILENAMEW = core::mem::zeroed();
        ofn.lStructSize = size_of::<OPENFILENAMEW>() as DWORD;
        ofn.hwndOwner = hwnd;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = file_buf.len() as DWORD;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

        if GetOpenFileNameW(&mut ofn) == 0 {
            return;
        }
        let end = file_buf.iter().position(|&c| c == 0).unwrap_or(0);
        let program = String::from_utf16_lossy(&file_buf[..end]);
        if program.is_empty() {
            return;
        }
        match BoxManager::open(None).and_then(|mgr| {
            mgr.run(&RunOptions {
                box_name: box_name.to_string(),
                program,
                inject_hook: true,
                ..Default::default()
            })
        }) {
            Ok(res) => {
                refresh_list();
                msg_box(
                    hwnd,
                    "RustBoxie",
                    &format!("Started PID {} in '{}' ({})", res.pid, res.box_name, res.mode),
                    MB_OK | MB_ICONINFORMATION,
                );
            }
            Err(e) => {
                msg_box(hwnd, "Launch Failed", &e.to_string(), MB_OK | MB_ICONWARNING);
            }
        }
    }

    unsafe fn layout_controls(hwnd: HWND) {
        let mut rc = RECT::default();
        GetClientRect(hwnd, &mut rc);
        let w = rc.right - rc.left;
        let h = rc.bottom - rc.top;
        UI.with(|cell| {
            let guard = cell.borrow();
            let Some(ui) = guard.as_ref() else {
                return;
            };
            let mut x = 10;
            let y = 10;
            let bw = 90;
            let bh = 28;
            for &btn in &ui.buttons {
                MoveWindow(btn, x, y, bw, bh, 1);
                x += bw + 6;
            }
            let list_top = 48;
            let status_h = 26;
            MoveWindow(ui.list, 10, list_top, (w - 20).max(100), (h - list_top - status_h - 6).max(80), 1);
            MoveWindow(ui.status, 0, (h - status_h).max(0), w.max(100), status_h, 1);
        });
    }

    extern "system" fn wnd_proc(hwnd: HWND, msg: UINT, wp: WPARAM, lp: LPARAM) -> LRESULT {
        unsafe {
            match msg {
                WM_CREATE => {
                    let hinst = GetModuleHandleW(ptr::null());
                    let btn_cls = to_wide_nul("BUTTON");
                    let lb_cls = to_wide_nul("LISTBOX");
                    let st_cls = to_wide_nul("STATIC");
                    let ui_face = to_wide_nul("Segoe UI");
                    let mono_face = to_wide_nul("Consolas");

                    let font_ui = CreateFontW(-13, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0, ui_face.as_ptr());
                    let font_mono = CreateFontW(-13, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0, mono_face.as_ptr());

                    let specs: &[(&str, usize)] = &[
                        ("Run...", ID_BTN_RUN),
                        ("New Box", ID_BTN_NEW),
                        ("New Isolated", ID_BTN_NEW_ISO),
                        ("Snapshot", ID_BTN_SNAP),
                        ("Recover", ID_BTN_RECOVER),
                        ("Kill All", ID_BTN_KILL),
                        ("Delete", ID_BTN_DELETE),
                        ("Edit INI", ID_BTN_INI),
                        ("Refresh", ID_BTN_REFRESH),
                    ];
                    let mut buttons = Vec::with_capacity(specs.len());
                    for &(label, id) in specs {
                        let lw = to_wide_nul(label);
                        let b = CreateWindowExW(
                            0,
                            btn_cls.as_ptr(),
                            lw.as_ptr(),
                            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                            0, 0, 90, 28,
                            hwnd,
                            id as HMENU,
                            hinst,
                            ptr::null_mut(),
                        );
                        SendMessageW(b, WM_SETFONT, font_ui as WPARAM, 1);
                        buttons.push(b);
                    }

                    let list = CreateWindowExW(
                        WS_EX_CLIENTEDGE,
                        lb_cls.as_ptr(),
                        ptr::null(),
                        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT,
                        10, 48, 860, 380,
                        hwnd,
                        ID_LISTBOX as HMENU,
                        hinst,
                        ptr::null_mut(),
                    );
                    SendMessageW(list, WM_SETFONT, font_mono as WPARAM, 1);

                    let status = CreateWindowExW(
                        0,
                        st_cls.as_ptr(),
                        ptr::null(),
                        WS_CHILD | WS_VISIBLE | SS_LEFT,
                        0, 434, 880, 26,
                        hwnd,
                        ptr::null_mut(),
                        hinst,
                        ptr::null_mut(),
                    );
                    SendMessageW(status, WM_SETFONT, font_ui as WPARAM, 1);

                    // System tray icon
                    let mut nid: NOTIFYICONDATAW = core::mem::zeroed();
                    nid.cbSize = size_of::<NOTIFYICONDATAW>() as DWORD;
                    nid.hWnd = hwnd;
                    nid.uID = 1;
                    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                    nid.uCallbackMessage = WM_TRAY;
                    nid.hIcon = LoadIconW(ptr::null_mut(), IDI_APPLICATION);
                    let tip = format!("RustBoxie v{RUSTBOXIE_VERSION}");
                    for (dst, u) in nid.szTip.iter_mut().take(127).zip(tip.encode_utf16()) {
                        *dst = u;
                    }
                    let tray_added = Shell_NotifyIconW(NIM_ADD, &nid) != 0;

                    UI.with(|cell| {
                        *cell.borrow_mut() = Some(UiState {
                            list,
                            status,
                            buttons,
                            font_ui,
                            font_mono,
                            box_names: Vec::new(),
                            tray_added,
                        });
                    });
                    layout_controls(hwnd);
                    refresh_list();
                    0
                }
                WM_SIZE => {
                    layout_controls(hwnd);
                    0
                }
                WM_TRAY => {
                    if lp == WM_LBUTTONDBLCLK {
                        ShowWindow(hwnd, SW_RESTORE);
                        SetForegroundWindow(hwnd);
                    } else if lp == WM_RBUTTONUP {
                        let menu = CreatePopupMenu();
                        let s_open = to_wide_nul("Open RustBoxie");
                        let s_run = to_wide_nul("Run in DefaultBox...");
                        let s_exit = to_wide_nul("Exit");
                        AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN, s_open.as_ptr());
                        AppendMenuW(menu, MF_STRING, ID_TRAY_RUN, s_run.as_ptr());
                        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
                        AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, s_exit.as_ptr());
                        let mut pt = POINT::default();
                        GetCursorPos(&mut pt);
                        SetForegroundWindow(hwnd);
                        TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, ptr::null());
                        DestroyMenu(menu);
                    }
                    0
                }
                WM_COMMAND => {
                    let id = wp & 0xFFFF;
                    let notif = ((wp >> 16) & 0xFFFF) as WORD;
                    if id == ID_LISTBOX && notif == LBN_DBLCLK {
                        if let Some(b) = selected_box() {
                            launch_picker_for_box(hwnd, &b);
                        }
                        return 0;
                    }
                    match id {
                        ID_BTN_RUN | ID_TRAY_RUN => {
                            let b = selected_box().unwrap_or_else(|| "DefaultBox".to_string());
                            launch_picker_for_box(hwnd, &b);
                        }
                        ID_BTN_NEW | ID_BTN_NEW_ISO => {
                            let isolated = id == ID_BTN_NEW_ISO;
                            if let Ok(mut mgr) = BoxManager::open(None) {
                                let base = if isolated { "Isolated" } else { "Box" };
                                let mut n = 1usize;
                                while mgr.config.section(&format!("{base}{n}")).is_some() {
                                    n += 1;
                                }
                                let name = format!("{base}{n}");
                                match mgr.create_box(&name, isolated) {
                                    Ok(_) => refresh_list(),
                                    Err(e) => {
                                        msg_box(hwnd, "Create Failed", &e.to_string(), MB_OK | MB_ICONWARNING);
                                    }
                                }
                            }
                        }
                        ID_BTN_SNAP => {
                            if let Some(b) = selected_box() {
                                if let Ok(mgr) = BoxManager::open(None) {
                                    let paths = mgr.resolve_paths(&b);
                                    let snaps = mgr.snapshots(&b);
                                    let count = snaps.list().map(|v| v.len()).unwrap_or(0) + 1;
                                    let sname = format!("snap_{count}");
                                    match snaps.create(&paths.file_root, &sname) {
                                        Ok(info) => {
                                            msg_box(
                                                hwnd,
                                                "Snapshot Created",
                                                &format!("Saved '{sname}' for '{b}' ({} files)", info.file_count),
                                                MB_OK | MB_ICONINFORMATION,
                                            );
                                        }
                                        Err(e) => {
                                            msg_box(hwnd, "Snapshot Failed", &e.to_string(), MB_OK | MB_ICONWARNING);
                                        }
                                    }
                                }
                            }
                        }
                        ID_BTN_RECOVER => {
                            if let Some(b) = selected_box() {
                                if let Ok(mgr) = BoxManager::open(None) {
                                    let paths = mgr.resolve_paths(&b);
                                    let policy = mgr.resolve_policy(&b);
                                    match recovery::scan_recoverable(&paths.file_root, Some(&policy)) {
                                        Ok(entries) => {
                                            let preview: String = entries
                                                .iter()
                                                .take(15)
                                                .map(|e| format!("- {}", e.relative_path.display()))
                                                .collect::<Vec<_>>()
                                                .join("\n");
                                            let msg = if entries.is_empty() {
                                                format!("No staged files found in '{b}'.")
                                            } else {
                                                format!(
                                                    "Found {} file(s) in '{b}':\n\n{preview}\n\nRecover via: rustboxie recover {b} --apply <DEST>",
                                                    entries.len()
                                                )
                                            };
                                            msg_box(hwnd, "Recovery Preview", &msg, MB_OK | MB_ICONINFORMATION);
                                        }
                                        Err(e) => {
                                            msg_box(hwnd, "Recover Failed", &e.to_string(), MB_OK | MB_ICONWARNING);
                                        }
                                    }
                                }
                            }
                        }
                        ID_BTN_KILL => {
                            if let Some(b) = selected_box() {
                                if let Ok(mgr) = BoxManager::open(None) {
                                    let mut killed = 0usize;
                                    for p in mgr.state().load() {
                                        if p.box_name.eq_ignore_ascii_case(&b)
                                            && rustboxie_core::windows::process::kill_pid(p.pid).is_ok()
                                        {
                                            killed += 1;
                                        }
                                    }
                                    let _ = mgr.state().remove_box(&b);
                                    refresh_list();
                                    msg_box(
                                        hwnd,
                                        "Terminate All",
                                        &format!("Terminated {killed} process(es) in '{b}'."),
                                        MB_OK | MB_ICONINFORMATION,
                                    );
                                }
                            }
                        }
                        ID_BTN_DELETE => {
                            if let Some(b) = selected_box() {
                                let ans = msg_box(
                                    hwnd,
                                    "Confirm Delete",
                                    &format!("Delete sandbox '{b}' contents and config entry?"),
                                    MB_YESNO | MB_ICONWARNING,
                                );
                                if ans == IDYES {
                                    if let Ok(mut mgr) = BoxManager::open(None) {
                                        match mgr.delete_box(&b, true) {
                                            Ok(()) => refresh_list(),
                                            Err(e) => {
                                                msg_box(hwnd, "Delete Failed", &e.to_string(), MB_OK | MB_ICONWARNING);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        ID_BTN_INI => {
                            if let Ok(mgr) = BoxManager::open(None) {
                                if !mgr.config_path.exists() {
                                    let _ = mgr.save_config();
                                }
                                let verb = to_wide_nul("open");
                                let file = to_wide_nul(&mgr.config_path.to_string_lossy());
                                ShellExecuteW(hwnd, verb.as_ptr(), file.as_ptr(), ptr::null(), ptr::null(), SW_SHOW);
                            }
                        }
                        ID_BTN_REFRESH => refresh_list(),
                        ID_TRAY_OPEN => {
                            ShowWindow(hwnd, SW_SHOW);
                            SetForegroundWindow(hwnd);
                        }
                        ID_TRAY_EXIT => {
                            PostQuitMessage(0);
                        }
                        _ => {}
                    }
                    0
                }
                WM_CLOSE => {
                    ShowWindow(hwnd, SW_HIDE);
                    let has_tray = UI.with(|c| c.borrow().as_ref().map(|u| u.tray_added).unwrap_or(false));
                    if !has_tray {
                        PostQuitMessage(0);
                    }
                    0
                }
                WM_DESTROY => {
                    UI.with(|cell| {
                        if let Some(ui) = cell.borrow_mut().take() {
                            if ui.tray_added {
                                let mut nid: NOTIFYICONDATAW = core::mem::zeroed();
                                nid.cbSize = size_of::<NOTIFYICONDATAW>() as DWORD;
                                nid.hWnd = hwnd;
                                nid.uID = 1;
                                Shell_NotifyIconW(NIM_DELETE, &nid);
                            }
                            DeleteObject(ui.font_ui as *mut c_void);
                            DeleteObject(ui.font_mono as *mut c_void);
                        }
                    });
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, wp, lp),
            }
        }
    }

    pub unsafe fn run() {
        let hinst = GetModuleHandleW(ptr::null());
        let cls_name = to_wide_nul("RustBoxieMainWindow");
        let title = to_wide_nul(&format!("RustBoxie v{RUSTBOXIE_VERSION} — Sandbox Manager"));

        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as UINT,
            style: 0,
            lpfnWndProc: wnd_proc,
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: LoadIconW(ptr::null_mut(), IDI_APPLICATION),
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_WINDOW + 1) as HBRUSH,
            lpszMenuName: ptr::null(),
            lpszClassName: cls_name.as_ptr(),
            hIconSm: ptr::null_mut(),
        };
        if RegisterClassExW(&wc) == 0 {
            let _ = GetLastError();
        }

        let hwnd = CreateWindowExW(
            0,
            cls_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            900,
            500,
            ptr::null_mut(),
            ptr::null_mut(),
            hinst,
            ptr::null_mut(),
        );
        if hwnd.is_null() {
            return;
        }
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
