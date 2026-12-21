# Changelog

## 0.2.1-beta.1 — 2026-12-21

Complete **zero-Sandboxie-collision** isolation and new **self-contained native Rust installer** (`rustboxie-setup.exe`).

### Added
- `rustboxie-setup` (`rustboxie-setup.exe`): Zero-dependency native Rust Windows installer & uninstaller. Builds with `--features bundle` to embed `rustboxie.exe`, `rustboxie_gui.exe`, `rustboxie_svc.exe`, `rustboxie_hook.dll`, and `RustBoxie.default.ini` inside a single executable. Supports double-click native Win32 dialog and `--install`/`--uninstall`/`--status`/`--all-users`/`--dir`/`--no-path`/`--no-shortcut`/`--purge-data`/`--silent` CLI flags, Windows Settings (Add/Remove Programs) registration, Start Menu shortcuts, and clean idempotent `PATH` management.
- `templates/RustBoxie.default.ini` replacing `templates/Sandboxie.default.ini`.
- Native RustBoxie constants in `rustboxie-proto` (`RUSTBOXIE_APP_NAME`, `RUSTBOXIE_INI_FILE`, `RUSTBOXIE_DEFAULT_*_ROOT`, `RUSTBOXIE_DRV_DEVICE_NAME`, `RUSTBOXIE_SVC_PIPE_NAME`, `RUSTBOXIE_UNINSTALL_KEY`, `RUSTBOXIE_TITLE_SUFFIX`).

### Changed (Zero Collision with Sandboxie)
- Removed automatic lookup of `C:\Windows\Sandboxie.ini` from `BoxManager::default_config_path()`. RustBoxie now uses `RUSTBOXIE_CONFIG`, portable `RustBoxie.ini` beside the exe, or `%APPDATA%\RustBoxie\RustBoxie.ini`.
- Changed default `FileRootPath` to `%SystemDrive%\RustBoxie\%USER%\%SANDBOX%`, `KeyRootPath` to `\REGISTRY\USER\RustBoxie_%USER%_%SANDBOX%`, and `IpcRootPath` to `\RustBoxie\%USER%\%SANDBOX%\Session_%SESSION%`.
- Changed window title marker in `rustboxie_hook.dll` from ` [#]` to ` [RB]`.
- Updated CI workflow to build, smoke-test, checksum, and publish `rustboxie-setup-<tag>-windows-{x64,arm64}.exe` alongside the portable ZIP and standalone CLI.

## 0.2.0-beta.1 — 2026-12-21

Expanded RustBoxie into an 8-crate zero-dependency pure-Rust suite with native Win32 GUI, IPC service, IAT hook DLL, and `#![no_std]` kernel driver core.

## 0.1.0-alpha.1 — 2026-12-21

Initial pure-Rust rewrite of Sandboxie v5.74.2 core user-mode tooling (`RustBoxie`).
