# Changelog

## 0.2.0-beta.1 — 2026-12-21

Major completion release expanding RustBoxie into a full 8-crate zero-dependency pure-Rust suite with native Win32 GUI, IPC service, IAT hook DLL, and `#![no_std]` kernel driver core.

### Added
- `rustboxie-gui` (`rustboxie_gui.exe`): Ultra-compact native Win32 GUI Manager (zero Qt/WebView2) with sandbox list, action bar (`Run`, `New Box`, `New Isolated`, `Snapshot`, `Recover`, `Kill All`, `Delete`, `Edit INI`, `Refresh`), file picker, status bar, and system tray icon.
- `rustboxie-svc` (`rustboxie_svc.exe`): Named Pipe IPC service (`\\.\pipe\RustBoxieSvc`) implementing Sandboxie `MsgHeader` wire protocol (`MSGID_SBIE_INI_GET_VERSION`, `MSGID_SBIE_INI_GET_PATH`, `MSGID_PROCESS_KILL_ONE`, `MSGID_PROCESS_KILL_ALL`, `MSGID_QUEUE_PUTREQ`/`GETREQ`).
- `rustboxie-hook` (`rustboxie_hook.dll`): Compact PE32+/ARM64 IAT hook & copy-on-write redirection DLL (`CreateFileW`, `DeleteFileW`, `CreateDirectoryW`, `SetWindowTextW` ` [#]` suffix) with C ABI exports.
- `rustboxie-drv`: `#![no_std]` kernel-mode core crate with `ULONG64[8]` IOCTL validator, caller privilege gate, box name validator, and `--features wdk` entry point skeleton.
- `rustboxie-core`: Pure-Rust FIPS 180-4 SHA-256 implementation (`manifest.sha256` on export + `verify_export`), Sandboxie `drive\<X>\...` path translator, native Win32 Private Desktop isolation (`CreateDesktopW`), optional `--inject` hook DLL loader, `NeverDelete` protection, `Include=` config merging, and Named Pipe IPC client.
- `rustboxie-conf`: Config validator (`IniConfig::validate`), `OpenWinClass`/`ClosedWinClass`, `AllowDomain`/`BlockDomain`/`BlockPort`/`NetworkAccess`, `CopyLimitKb`, `AutoExec`, `NeverDelete`.
- `rustboxie-cli`: New commands `gui`, `svc`, `check`, `sha256`, `verify`, `policy ... winclass|net`, `--force`, `--inject`, and `Start.exe`-compatible flags (`/box:<BOX>`, `/terminate`, `/terminate_all`, `/listpids`).
- `.github/workflows/windows-build.yml`: Builds, tests, smoke-tests, checksums, and releases all 4 Windows binaries (`x64` & `arm64`).

## 0.1.0-alpha.1 — 2026-12-21

Initial pure-Rust rewrite of Sandboxie v5.74.2 core user-mode tooling (`RustBoxie`).
