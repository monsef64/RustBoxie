# RustBoxie

A compact, **zero-dependency pure-Rust rewrite** of core [Sandboxie](https://github.com/sandboxie-plus/Sandboxie) (v5.74.2) user-mode tooling, configuration engine, policy evaluator, ABI/IPC bridge, and native Windows process isolation runtime.

## Why RustBoxie?

The upstream Sandboxie v5.74.2 codebase totals **~494,206 lines** across 1,084 files (C/C++/Qt/MFC/WDK/ASM):

| Upstream Component | Size | RustBoxie Replacement |
|---|---|---|
| `Sandboxie/core/dll` (SbieDll hooks) | 121,583 lines | ABI & policy layer (`rustboxie-proto`, `rustboxie-conf`) |
| `Sandboxie/core/drv` (SbieDrv kernel driver) | 54,896 lines | Live `SbieDrv.sys` IOCTL bridge (`API_SBIEDRV_CTLCODE`) |
| `Sandboxie/apps/control` (MFC UI) | 42,498 lines | Unified compact CLI (`rustboxie-cli`) |
| `Sandboxie/core/svc` (SbieSvc IPC service) | 36,570 lines | Wire protocol structs & packet builders (`rustboxie-proto`) |
| `SandboxiePlus/*` (Qt GUI + helpers) | ~80,000+ lines | Native zero-Qt binary (no heavy framework DLLs) |
| `Sandboxie/apps/start` + `apps/ini` | ~9,000+ lines | `rustboxie run` / `rustboxie config` |

### Key Goals
- **Zero external crates** — fast clean builds, zero supply-chain bloat, deterministic CI.
- **Tiny release binary** — compiled with `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, and `strip = "symbols"`.
- **Sandboxie.ini compatible** — preserves section order, multi-value keys, UTF-8 / UTF-8 BOM / UTF-16LE BOM / UTF-16BE BOM encodings, and atomic writes.
- **Native Windows isolation** — Restricted Tokens (`DISABLE_MAX_PRIVILEGE | LUA_TOKEN`), Low Integrity Level (`S-1-16-4096`), optional AppContainer (`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`), Job Objects (process count, memory limits, UI restrictions, kill-on-close), and redirected `USERPROFILE` / `APPDATA` / `LOCALAPPDATA` / `TEMP` / `TMP`.
- **Drop-in `SbieDrv.sys` bridge** — communicates directly with an installed Sandboxie kernel driver via `\Device\SandboxieDriverApi` (`CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_NEITHER, FILE_ANY_ACCESS)` = `0x00222007`).

## Workspace Layout

```
crates/
├── rustboxie-proto/   # Sandboxie v5.74.2 API_*, SVC_*, MSGID_*, NTSTATUS, UNICODE_STRING64
├── rustboxie-conf/    # Order-preserving INI engine, wildcard matcher, variable expander, policy evaluator, built-in templates
├── rustboxie-core/    # Box lifecycle, safe file recovery, snapshots, export/import, Windows FFI isolation & SbieDrv/SbieSvc clients
└── rustboxie-cli/     # Single compact binary: rustboxie.exe
templates/
└── Sandboxie.default.ini
```

## Quick Start

```powershell
# Inspect version and live SbieDrv status
rustboxie version
rustboxie status

# Initialize a default Sandboxie.ini
rustboxie config init

# Create a hardened sandbox and inspect it
rustboxie create WebBox --isolated
rustboxie info WebBox

# Launch a program isolated inside WebBox
rustboxie run --box WebBox --drop-admin --low-il --wait -- cmd.exe /c echo hello

# Evaluate a Sandboxie access rule
rustboxie policy WebBox file "C:\Users\alice\Documents\secret.docx"

# Snapshot & restore sandbox contents
rustboxie snapshot create WebBox clean
rustboxie snapshot list WebBox
rustboxie snapshot restore WebBox clean

# Preview & safely recover sandboxed files (blocks symlink/traversal escapes)
rustboxie recover WebBox
rustboxie recover WebBox --apply C:\Recovered

# Query an installed SbieDrv.sys kernel driver directly
rustboxie driver version
rustboxie driver ps
rustboxie driver paths DefaultBox
```

## Building

```bash
# Run unit tests
cargo test --workspace

# Build compact release binary
cargo build --release -p rustboxie-cli
```

Prebuilt Windows binaries (`x64` and `arm64`) are built automatically by `.github/workflows/windows-build.yml` on GitHub Actions.

## Scope & Honest Limitations (v0.1.0-alpha.1)

RustBoxie v0.1.0-alpha.1 provides a complete pure-Rust user-mode configuration/policy engine, sandbox manager, native Windows AppContainer/Restricted-Token/Job-Object launcher, and live `SbieDrv.sys` IOCTL client.

It does **not** currently include a signed Windows kernel-mode minifilter driver (`.sys`) or inline Win32 syscall-hooking DLL (`SbieDll.dll`). When you need kernel-enforced filesystem/registry copy-on-write interception, run RustBoxie alongside an installed `SbieDrv.sys` using `rustboxie driver ...`.

## License

Retains upstream dual licensing files:
- [`LICENSE.Classic`](./LICENSE.Classic) (GPLv3)
- [`LICENSE.Plus`](./LICENSE.Plus)
