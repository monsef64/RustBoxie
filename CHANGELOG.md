# Changelog

## 0.2.3-beta.1 — 2026-12-21

Fixed **opening the same app in different sandboxes simultaneously** (multi-instance single-instance lock isolation).

### Fixed
- `rustboxie-hook` (`rustboxie_hook.dll`): Added per-box kernel IPC object namespacing (`namespace_ipc_name`: `Global\` / `Local\` / `Session\<n>\` -> `Local\RB_<BOX>_<Name>`) across `CreateMutexW`, `CreateMutexExW`, `OpenMutexW`, `CreateEventW`, `OpenEventW`, `CreateSemaphoreW`, `OpenSemaphoreW`, `CreateFileMappingW`, and `OpenFileMappingW`, plus `FindWindowW` / `FindWindowExW` cross-process filtering so single-instance apps don't see instances running in another box or on the host.
- `rustboxie-hook`: Extended IAT matcher to also hook imports via `kernelbase.dll` and `api-ms-win-core-*` API-set forwarders on Windows 10/11, and exposed `rustboxie_hook_namespace_ipc`.
- `rustboxie-gui` (`rustboxie_gui.exe`): Enabled `inject_hook: true` when launching apps from the GUI so IPC isolation, path redirection, drive rules, and `[RB]` window titles are active automatically.
- `rustboxie-cli`: Enabled `inject_hook: true` by default on `rustboxie run` (added `--no-inject` opt-out; kept `--inject`).
- `rustboxie-conf` / `rustboxie-core`: Added optional `DisableIpcIsolation=y` opt-out and exported `RUSTBOXIE_IPC_ISOLATION`.

## 0.2.2-beta.1 — 2026-12-21

Added first-class **hard-drive access rules** across config, policy evaluator, IAT hook DLL, Windows launcher env, and CLI.

### Added
- `rustboxie-conf`: `AllowHardDrives=y`, `OpenDrive=<DRIVE|*>`, `ReadDrive=<DRIVE|*>`, and `ClosedDrive=<DRIVE|*>` rules with precedence `BlockNetworkFiles` > `ClosedFilePath` > `ClosedDrive` > `ReadFilePath` > `ReadDrive` > `WriteFilePath` > `OpenFilePath` > `OpenDrive` / `AllowHardDrives` > `Redirect`. Added `DriveSpec`, `parse_drive_spec`, `extract_drive_letter`, and `BoxPolicy::eval_drive_access`.
- `rustboxie-hook` (`rustboxie_hook.dll`): Enforces `RUSTBOXIE_ALLOW_DRIVES`, `RUSTBOXIE_OPEN_DRIVES`, `RUSTBOXIE_READ_DRIVES`, and `RUSTBOXIE_CLOSED_DRIVES` in `CreateFileW`, `DeleteFileW`, and `CreateDirectoryW` (returns `ERROR_ACCESS_DENIED` on closed drives and read-only write/delete attempts; passes open drives directly through without redirection).
- `rustboxie-core`: Exports active drive rules to launched processes via `build_env_block`.
- `rustboxie-cli`: New `rustboxie drive <BOX> allow|readonly|deny|remove|list [DRIVE|all]` command and `rustboxie policy <BOX> drive <DRIVE>`.
- `templates/RustBoxie.default.ini`: Documented commented examples for `AllowHardDrives`, `OpenDrive`, `ReadDrive`, and `ClosedDrive`.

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
