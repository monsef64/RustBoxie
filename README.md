# RustBoxie

A compact, **zero-dependency pure-Rust rewrite** of [Sandboxie](https://github.com/sandboxie-plus/Sandboxie) (v5.74.2) delivering a unified CLI, native Win32 GUI manager (zero Qt), Named Pipe IPC service, PE IAT hook/redirection DLL, `#![no_std]` kernel driver core, and live `SbieDrv.sys` IOCTL bridge.

## Architecture (8 Zero-Dependency Rust Crates)

| Crate | Artifact | Purpose |
|---|---|---|
| `rustboxie-proto` | lib | Sandboxie v5.74.2 ABI constants (`API_*`, `SVC_*`, `MSGID_*`, `SBIE_FLAG_*`, `MONITOR_*`, `NTSTATUS`, `UNICODE_STRING64`, `CTL_CODE 0x00222007`) |
| `rustboxie-conf` | lib | Order-preserving `Sandboxie.ini` parser/atomic writer (UTF-8/UTF-16 BOM), `Include=` merging, validation, linear-time wildcard matcher, variable expander, built-in templates, file/key/IPC/WinClass/firewall policy evaluator |
| `rustboxie-core` | lib | Box lifecycle (`NeverDelete`, presets), traversal-safe file recovery, immutable snapshots, pure-Rust FIPS 180-4 SHA-256 export verification, `drive\<X>\...` path translator, native Windows isolation (Restricted Tokens, Low IL, AppContainer, Job Objects, Private Desktop, DLL injection), live `SbieDrv.sys` & `RustBoxieSvc` clients |
| `rustboxie-drv` | `#![no_std]` lib | Kernel-safe API privilege gate, `ULONG64[8]` IOCTL validator, box name validator, WDK feature-gated entry point skeleton (`--features wdk`) |
| `rustboxie-hook` | **`rustboxie_hook.dll`** | Compact PE32+/ARM64 IAT hook DLL (`CreateFileW`, `DeleteFileW`, `CreateDirectoryW`, `SetWindowTextW` `[#]` suffix) + C ABI exports |
| `rustboxie-svc` | **`rustboxie_svc.exe`** | Named Pipe IPC service (`\\.\pipe\RustBoxieSvc`) speaking Sandboxie `MsgHeader` wire protocol (`MSGID_SBIE_INI_*`, `MSGID_PROCESS_*`, `MSGID_QUEUE_*`) |
| `rustboxie-gui` | **`rustboxie_gui.exe`** | Ultra-compact native Win32 GUI manager (no Qt, no WebView2!) with sandbox list, action buttons, file picker, status bar, and system tray icon |
| `rustboxie-cli` | **`rustboxie.exe`** | Single-binary CLI replacing `Start.exe` + `SbieIni.exe` + driver tools, including `Start.exe`-style `/box:Name` compatibility flags and `--json` output |

## Why It's Fast & Tiny

- **Zero external crates** across the entire workspace — compiles cleanly in seconds with no supply-chain bloat.
- **Release profile**: `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`.
- **Total suite size**: All 4 Windows binaries combined (`rustboxie.exe` + `rustboxie_gui.exe` + `rustboxie_svc.exe` + `rustboxie_hook.dll`) are under ~1 MB total — compared to tens of MB for Qt-based Sandboxie-Plus installers.

## Quick Start

```powershell
# Launch the native Win32 GUI manager
rustboxie_gui.exe
# or:
rustboxie gui

# Inspect status, validate config, and check SbieDrv.sys
rustboxie status
rustboxie check

# Create a hardened sandbox and run a program inside it
rustboxie create WebBox --isolated
rustboxie run --box WebBox --drop-admin --low-il --private-desktop --inject --wait -- cmd.exe /c echo hello

# Start.exe-compatible syntax
rustboxie /box:DefaultBox notepad.exe
rustboxie /box:DefaultBox /terminate
rustboxie /terminate_all

# Evaluate file, registry, IPC, window class, and firewall rules
rustboxie policy WebBox file "C:\Users\alice\Documents\secret.docx"
rustboxie policy WebBox winclass TaskManagerWindow
rustboxie policy WebBox net "ads.tracker.example:443"

# Snapshots, safe recovery, and SHA-256 verified export/import
rustboxie snapshot create WebBox clean
rustboxie recover WebBox
rustboxie recover WebBox --apply C:\Recovered
rustboxie export WebBox C:\Backups\WebBox
rustboxie verify C:\Backups\WebBox

# Talk to RustBoxie IPC service or an installed SbieDrv.sys kernel driver
rustboxie svc start
rustboxie svc ping
rustboxie driver version
rustboxie driver ps
```

## Building

```bash
cargo test --workspace
cargo build --release -p rustboxie-cli -p rustboxie-gui -p rustboxie-svc -p rustboxie-hook
```

Prebuilt Windows `x64` and `arm64` release ZIP archives, standalone executables, and SHA-256 checksums are built and published automatically by `.github/workflows/windows-build.yml`.

## Scope & Honest Limitations (v0.2.0-beta.1)

- `rustboxie_hook.dll` uses user-mode PE32+/ARM64 IAT patching (suitable for standard dynamically imported Win32 API calls); it does **not** perform inline syscall hooking like `SbieDll.dll`.
- `rustboxie-drv` provides the verified `#![no_std]` kernel core and `--features wdk` entry-point skeleton, but a signed `.sys` minifilter binary requires the WDK and an EV code-signing certificate and is not shipped in this release. When kernel-enforced copy-on-write interception is required, run RustBoxie alongside an installed `SbieDrv.sys` via `rustboxie driver ...`.

## License

Retains upstream dual licensing files:
- [`LICENSE.Classic`](./LICENSE.Classic) (GPLv3)
- [`LICENSE.Plus`](./LICENSE.Plus)
