# RustBoxie

A compact, **zero-dependency pure-Rust sandboxing suite** with a **self-contained native Rust installer** (`rustboxie-setup.exe`), native Win32 GUI manager (zero Qt), CLI, Named Pipe IPC service, PE IAT hook DLL, and `#![no_std]` kernel driver core.

**100% isolated from Sandboxie** — you can install and run RustBoxie side-by-side with Sandboxie on the same Windows PC with zero file, path, registry, pipe, or window-marker collisions.

## Zero Collision with Sandboxie

| Surface | Sandboxie (never touched) | RustBoxie |
|---|---|---|
| Installer | Inno `Sandboxie-Plus-*.exe` | Native Rust **`rustboxie-setup.exe`** (single file, embedded payload) |
| Install dir | `C:\Program Files\Sandboxie-Plus` | `%LOCALAPPDATA%\Programs\RustBoxie` (or `%ProgramFiles%\RustBoxie` with `--all-users`) |
| Config file | `C:\Windows\Sandboxie.ini` | `%APPDATA%\RustBoxie\RustBoxie.ini` (portable: `RustBoxie.ini` beside exe) |
| Default sandbox root | `C:\Sandbox\%USER%\%SANDBOX%` | `%SystemDrive%\RustBoxie\%USER%\%SANDBOX%` |
| Registry root | `\REGISTRY\USER\Sandbox_%USER%_%SANDBOX%` | `\REGISTRY\USER\RustBoxie_%USER%_%SANDBOX%` |
| IPC namespace | `\Sandbox\%USER%\%SANDBOX%\Session_%SESSION%` | `\RustBoxie\%USER%\%SANDBOX%\Session_%SESSION%` |
| IPC pipe | `\RPC Control\SbieSvcPort` | `\\.\pipe\RustBoxieSvc` |
| Window marker | `[#]` | `[RB]` |
| Uninstall registry key | `...\Uninstall\Sandboxie-Plus_is1` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\RustBoxie` |
| Start Menu folder | `Sandboxie-Plus` | `Programs\RustBoxie` |
| AppContainer prefix | — | `RustBoxie.<BoxName>` |

## Installation (Native Rust Installer — No Inno/NSIS, No Admin Required)

```powershell
# Interactive native Win32 setup dialog (double-click or run):
rustboxie-setup.exe

# Silent per-user install (%LOCALAPPDATA%\Programs\RustBoxie, adds PATH + Start Menu shortcut):
rustboxie-setup.exe --install --silent

# All-users install (%ProgramFiles%\RustBoxie, HKLM):
rustboxie-setup.exe --install --all-users --silent

# Check install & Sandboxie isolation status:
rustboxie-setup.exe --status

# Uninstall cleanly (preserves your sandboxes/config unless --purge-data is passed):
rustboxie-setup.exe --uninstall
```

Or extract the portable `.zip` anywhere (if you place a `RustBoxie.ini` next to `rustboxie.exe`, it runs in portable mode automatically).

## Architecture (9 Zero-Dependency Rust Crates)

| Crate | Artifact | Purpose |
|---|---|---|
| `rustboxie-proto` | lib | Wire protocol, ABI constants, and isolated RustBoxie default identities |
| `rustboxie-conf` | lib | Order-preserving `RustBoxie.ini` parser/atomic writer (UTF-8/UTF-16 BOM), `Include=` merging, validation, linear-time wildcard matcher, variable expander, built-in templates, file/key/IPC/WinClass/firewall policy evaluator |
| `rustboxie-core` | lib | Box lifecycle (`NeverDelete`, presets), traversal-safe file recovery, immutable snapshots, pure-Rust FIPS 180-4 SHA-256 export verification, `drive\<X>\...` path translator, native Windows isolation (Restricted Tokens, Low IL, AppContainer, Job Objects, Private Desktop, DLL injection), `RustBoxieSvc` & opt-in legacy `SbieDrv.sys` clients |
| `rustboxie-drv` | `#![no_std]` lib | Kernel-safe API privilege gate, `ULONG64[8]` IOCTL validator, box name validator, WDK feature-gated entry-point skeleton (`--features wdk`) |
| `rustboxie-hook` | **`rustboxie_hook.dll`** | Compact PE32+/ARM64 IAT hook DLL (`CreateFileW`, `DeleteFileW`, `CreateDirectoryW`, `SetWindowTextW` `[RB]` suffix) + C ABI exports |
| `rustboxie-svc` | **`rustboxie_svc.exe`** | Named Pipe IPC service (`\\.\pipe\RustBoxieSvc`) speaking `MsgHeader` wire protocol |
| `rustboxie-gui` | **`rustboxie_gui.exe`** | Ultra-compact native Win32 GUI manager (no Qt, no WebView2) with sandbox list, action buttons, file picker, status bar, and system tray icon |
| `rustboxie-setup` | **`rustboxie-setup.exe`** | Self-contained native Rust Windows installer & uninstaller (`--features bundle` embeds all 4 binaries + `RustBoxie.default.ini`) |
| `rustboxie-cli` | **`rustboxie.exe`** | Single-binary CLI with `/box:Name` compatibility flags and `--json` output |

## Quick Start

```powershell
# Launch the native Win32 GUI manager
rustboxie_gui.exe
# or:
rustboxie gui

# Inspect status, validate config, and list boxes
rustboxie status
rustboxie check

# Create a hardened sandbox and run a program inside it
rustboxie create WebBox --isolated
rustboxie run --box WebBox --drop-admin --low-il --private-desktop --inject --wait -- cmd.exe /c echo hello

# Evaluate file, registry, IPC, window class, firewall, and drive rules
rustboxie policy WebBox file "C:\Users\alice\Documents\secret.docx"
rustboxie policy WebBox winclass TaskManagerWindow
rustboxie policy WebBox net "ads.tracker.example:443"
rustboxie policy WebBox drive D:\

# Hard-drive access rules (allow / readonly / deny / remove / list)
rustboxie drive DefaultBox allow D:\         # direct read/write to D:
rustboxie drive DefaultBox allow all         # direct access to all fixed drives (ClosedDrive/ClosedFilePath still win)
rustboxie drive DefaultBox readonly E:\      # direct read-only on E:
rustboxie drive DefaultBox deny F:\          # block F: entirely
rustboxie drive DefaultBox list
rustboxie drive DefaultBox remove D:\

# Snapshots, safe recovery, and SHA-256 verified export/import
rustboxie snapshot create WebBox clean
rustboxie recover WebBox
rustboxie export WebBox C:\Backups\WebBox
rustboxie verify C:\Backups\WebBox
```

## Building

```bash
cargo test --workspace
cargo build --release -p rustboxie-cli -p rustboxie-gui -p rustboxie-svc -p rustboxie-hook
# Build self-contained installer with embedded binaries (PowerShell):
$env:RUSTBOXIE_PAYLOAD_DIR = (Resolve-Path target\x86_64-pc-windows-msvc\release).Path
cargo build --release --target x86_64-pc-windows-msvc -p rustboxie-setup --features bundle
```

## Scope & Honest Limitations (v0.2.1-beta.1)

- `rustboxie_hook.dll` uses user-mode PE32+/ARM64 IAT patching (not inline syscall hooking).
- `rustboxie-drv` provides the verified `#![no_std]` kernel core and `--features wdk` entry-point skeleton; shipping a signed `.sys` minifilter requires the WDK and an EV code-signing certificate.
- Legacy `SbieDrv.sys` interoperability remains strictly opt-in via `rustboxie driver ...` — RustBoxie never reads `C:\Windows\Sandboxie.ini` or modifies any Sandboxie files or keys.

## License

Retains upstream dual licensing files:
- [`LICENSE.Classic`](./LICENSE.Classic) (GPLv3)
- [`LICENSE.Plus`](./LICENSE.Plus)
