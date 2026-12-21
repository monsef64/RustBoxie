# Changelog

## 0.1.0-alpha.1 — 2026-12-21

Initial pure-Rust rewrite of Sandboxie v5.74.2 core user-mode tooling (`RustBoxie`).

### Added
- `rustboxie-proto`: Zero-dependency Sandboxie v5.74.2 ABI definitions (`API_*`, `SVC_*`, `MSGID_*`, `SBIE_FLAG_*`, `MONITOR_*`, `NTSTATUS`, `UNICODE_STRING64`, `ProcessWire` structs).
- `rustboxie-conf`: Order-preserving `Sandboxie.ini` parser/atomic writer (UTF-8, UTF-8 BOM, UTF-16LE/BE BOM), iterative linear-time wildcard matcher, `%USER%`/`%SID%`/`%SANDBOX%`/`%SESSION%`/`%Tmpl.*%` variable expander, built-in templates, and `BoxPolicy` evaluator.
- `rustboxie-core`: Sandbox lifecycle (`create`/`delete`/`list`/`info`/`export`/`import`), traversal-safe file recovery scanner/exporter, hardlink-backed snapshot/restore manager, lightweight TSV process tracker, native Windows isolation runtime (Restricted Tokens, Low Integrity Level, AppContainer, Job Objects, redirected profile/temp env), and direct `SbieDrv.sys` IOCTL + `SbieSvc` wire packet builders.
- `rustboxie-cli`: Compact single-binary CLI (`rustboxie.exe`) replacing `Start.exe`, `SbieIni.exe`, and driver status checks, with `--json` output for scripting.
- `.github/workflows/windows-build.yml`: Automated Linux test + Windows `x64`/`arm64` compact release build, smoke tests, SHA-256 checksums, and GitHub Release publishing.
