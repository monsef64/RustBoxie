//! Command handlers for `rustboxie`.

use std::path::PathBuf;

use rustboxie_conf::{builtin_templates, AccessDecision, Expander};
use rustboxie_core::{recovery, BoxManager, Error, Result, RunOptions};
use rustboxie_proto::{RUSTBOXIE_VERSION, SBIE_ABI_VERSION, SBIE_VERSION_STR};

use crate::output::{human_bytes, json_escape};

pub fn print_help() {
    println!(
        "\
RustBoxie v{RUSTBOXIE_VERSION} — isolated pure-Rust sandboxing suite (zero Sandboxie collision)

USAGE:
    rustboxie [--config <RustBoxie.ini>] <COMMAND> [ARGS...]

COMMANDS:
    run [-b BOX] [--wait] [--appcontainer] [--drop-admin] [--low-il] [--private-desktop] [--no-inject] [--cwd DIR] [--env K=V] -- <CMD> [ARGS...]
    list [--json]                             List configured sandboxes
    create <BOX> [--isolated]                 Create a sandbox (optional hardened preset)
    delete <BOX> [--keep-config] [--force]    Delete sandbox contents (and optionally INI section)
    info <BOX> [--json]                       Show resolved paths, flags, and disk usage
    status [--json]                           Show runtime, config, and SbieDrv driver status
    gui                                       Launch native Win32 GUI manager (rustboxie_gui.exe)
    svc start|ping|version|kill-all [BOX]     Control RustBoxie IPC service (rustboxie_svc.exe)
    check                                     Validate RustBoxie.ini syntax, names, and limits
    sha256 <FILE>                             Compute SHA-256 checksum (zero-dep pure Rust)
    config path                               Print active RustBoxie.ini path
    config init [PATH]                        Write default RustBoxie.ini
    config sections                           List INI sections
    config get <SEC> <KEY> [--no-global] [--expand]
    config set <SEC> <KEY> <VALUE>            Replace setting value
    config add <SEC> <KEY> <VALUE>            Append multi-value setting
    config del <SEC> <KEY> [VALUE]            Remove setting (or single matching value)
    config expand <BOX> <EXPR>                Expand Sandboxie variables (%USER%, %SANDBOX%, ...)
    config templates                          List built-in templates
    policy <BOX> file|key|ipc|winclass|net|drive <TARGET>
    drive <BOX> allow|readonly|deny|remove|list [DRIVE|all]
    recover <BOX> [DEST] [--apply] [--overwrite] [--include-ignored]
    snapshot create|list|restore|delete <BOX> [NAME]
    ps [--box BOX] [--json]                   List tracked (and driver) sandboxed processes
    kill <PID | --box BOX>                    Terminate sandboxed process(es)
    suspend <PID>                             Suspend a process (Windows)
    resume <PID>                              Resume a process (Windows)
    driver ping|version|ps|paths|reload|monitor|unload
    export <BOX> <DEST_DIR>                   Export sandbox files + box.ini + manifest.sha256
    import <BOX> <SRC_DIR>                    Import sandbox files + box.ini
    verify <EXPORT_DIR>                       Verify SHA-256 manifest of an exported sandbox
    version                                   Show version & Sandboxie ABI compatibility
    help                                      Show this help

COMPAT (Start.exe-style flags):
    rustboxie /box:<BOX> <CMD> [ARGS...]
    rustboxie /box:<BOX> /terminate
    rustboxie /terminate_all
    rustboxie /listpids"
    );
}

pub fn dispatch(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let cmd = args[0].as_str();
    let rest = &args[1..];

    match cmd {
        "help" | "-h" | "--help" => {
            print_help();
            Ok(0)
        }
        "version" | "-V" | "--version" => {
            println!(
                "rustboxie {RUSTBOXIE_VERSION} (Sandboxie ABI compat v{SBIE_VERSION_STR}, 0x{SBIE_ABI_VERSION:08X})"
            );
            Ok(0)
        }
        "run" => cmd_run(rest, config_path),
        "list" | "ls" => cmd_list(rest, config_path),
        "create" | "new" => cmd_create(rest, config_path),
        "delete" | "rm" => cmd_delete(rest, config_path),
        "info" => cmd_info(rest, config_path),
        "status" => cmd_status(rest, config_path),
        "gui" => cmd_gui(),
        "svc" => cmd_svc(rest),
        "check" => cmd_check(config_path),
        "sha256" => cmd_sha256(rest),
        "config" | "ini" => cmd_config(rest, config_path),
        "policy" => cmd_policy(rest, config_path),
        "drive" | "drives" => cmd_drive(rest, config_path),
        "recover" => cmd_recover(rest, config_path),
        "snapshot" | "snap" => cmd_snapshot(rest, config_path),
        "ps" => cmd_ps(rest, config_path),
        "kill" => cmd_kill(rest, config_path),
        "suspend" => cmd_suspend(rest),
        "resume" => cmd_resume(rest),
        "driver" | "drv" => cmd_driver(rest),
        "export" => cmd_export(rest, config_path),
        "import" => cmd_import(rest, config_path),
        "verify" => cmd_verify(rest),
        // Start.exe compatibility syntax
        s if s.starts_with("/box:") => cmd_start_compat(args, config_path),
        "/terminate_all" => cmd_kill_all_boxes(config_path),
        "/listpids" => cmd_ps(&[], config_path),
        other => Err(Error::Message(format!(
            "unknown command '{other}' (run 'rustboxie help')"
        ))),
    }
}

fn cmd_run(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let mut opts = RunOptions {
        box_name: "DefaultBox".to_string(),
        inject_hook: true,
        ..Default::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                i += 1;
                break;
            }
            "-b" | "--box" => {
                opts.box_name = need_arg(args, i + 1, "--box")?;
                i += 2;
            }
            "--wait" | "-w" => {
                opts.wait = true;
                i += 1;
            }
            "--appcontainer" | "--ac" => {
                opts.use_appcontainer = true;
                i += 1;
            }
            "--drop-admin" => {
                opts.drop_admin = true;
                i += 1;
            }
            "--low-il" => {
                opts.low_integrity = true;
                i += 1;
            }
            "--private-desktop" => {
                opts.private_desktop = true;
                i += 1;
            }
            "--inject" => {
                opts.inject_hook = true;
                i += 1;
            }
            "--no-inject" => {
                opts.inject_hook = false;
                i += 1;
            }
            "--cwd" => {
                opts.workdir = Some(PathBuf::from(need_arg(args, i + 1, "--cwd")?));
                i += 2;
            }
            "--env" => {
                let kv = need_arg(args, i + 1, "--env")?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| Error::Message("--env expects KEY=VALUE".into()))?;
                opts.env_overrides.push((k.to_string(), v.to_string()));
                i += 2;
            }
            s if s.starts_with('-') => {
                return Err(Error::Message(format!("unknown run flag '{s}'")));
            }
            _ => break,
        }
    }

    if i >= args.len() {
        return Err(Error::Message("run requires a program to execute".into()));
    }
    opts.program = args[i].clone();
    opts.args = args[i + 1..].to_vec();

    let mgr = BoxManager::open(config_path)?;
    let res = mgr.run(&opts)?;
    if let Some(code) = res.exit_code {
        return Ok(code);
    }
    println!(
        "started pid={} box={} mode={}",
        res.pid, res.box_name, res.mode
    );
    Ok(0)
}

fn cmd_list(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let as_json = args.iter().any(|a| a == "--json");
    let mgr = BoxManager::open(config_path)?;
    let boxes = mgr.list_boxes();

    if as_json {
        print!("[");
        for (idx, b) in boxes.iter().enumerate() {
            if idx > 0 {
                print!(",");
            }
            print!(
                "{{\"name\":\"{}\",\"enabled\":{},\"auto_delete\":{},\"drop_admin\":{},\"privacy\":{},\"appcontainer\":{},\"files\":{},\"bytes\":{},\"processes\":{},\"root\":\"{}\"}}",
                json_escape(&b.name),
                b.enabled,
                b.auto_delete,
                b.drop_admin_rights,
                b.privacy_mode,
                b.app_compartment,
                b.file_count,
                b.total_bytes,
                b.process_count,
                json_escape(&b.file_root.to_string_lossy()),
            );
        }
        println!("]");
        return Ok(0);
    }

    if boxes.is_empty() {
        println!("no sandboxes configured");
        return Ok(0);
    }
    println!(
        "{:<18} {:<7} {:<8} {:<10} {:<6} {}",
        "NAME", "STATE", "SIZE", "FILES", "PROCS", "FLAGS"
    );
    for b in boxes {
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
        println!(
            "{:<18} {:<7} {:<8} {:<10} {:<6} {}",
            b.name,
            if b.enabled { "on" } else { "off" },
            human_bytes(b.total_bytes),
            b.file_count,
            b.process_count,
            flags.join(",")
        );
    }
    Ok(0)
}

fn cmd_create(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let name = need_arg(args, 0, "BOX")?;
    let isolated = args.iter().any(|a| a == "--isolated" || a == "--strict");
    let mut mgr = BoxManager::open(config_path)?;
    let paths = mgr.create_box(&name, isolated)?;
    println!("created sandbox '{name}' at {}", paths.file_root.display());
    Ok(0)
}

fn cmd_delete(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let name = need_arg(args, 0, "BOX")?;
    let keep_cfg = args.iter().any(|a| a == "--keep-config");
    let force = args.iter().any(|a| a == "--force" || a == "-f");
    let mut mgr = BoxManager::open(config_path)?;
    mgr.delete_box_ex(&name, !keep_cfg, force)?;
    println!(
        "deleted sandbox '{name}'{}",
        if keep_cfg { " (contents only)" } else { "" }
    );
    Ok(0)
}

fn cmd_info(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let name = need_arg(args, 0, "BOX")?;
    let as_json = args.iter().any(|a| a == "--json");
    let mgr = BoxManager::open(config_path)?;
    let b = mgr.box_info(&name)?;
    let paths = mgr.resolve_paths(&name);
    let policy = mgr.resolve_policy(&name);

    if as_json {
        println!(
            "{{\"name\":\"{}\",\"enabled\":{},\"file_root\":\"{}\",\"key_root\":\"{}\",\"ipc_root\":\"{}\",\"files\":{},\"bytes\":{},\"processes\":{},\"drop_admin\":{},\"privacy\":{},\"appcontainer\":{},\"block_network_files\":{},\"copy_limit_kb\":{}}}",
            json_escape(&b.name),
            b.enabled,
            json_escape(&paths.file_root.to_string_lossy()),
            json_escape(&paths.key_root),
            json_escape(&paths.ipc_root),
            b.file_count,
            b.total_bytes,
            b.process_count,
            b.drop_admin_rights,
            b.privacy_mode,
            b.app_compartment,
            b.block_network_files,
            policy.profile.copy_limit_kb,
        );
        return Ok(0);
    }

    println!("Box:              {}", b.name);
    println!("Enabled:          {}", b.enabled);
    println!("FileRoot:         {}", paths.file_root.display());
    println!("KeyRoot:          {}", paths.key_root);
    println!("IpcRoot:          {}", paths.ipc_root);
    println!("UserDir:          {}", paths.user_dir.display());
    println!("TempDir:          {}", paths.temp_dir.display());
    println!("Files:            {} ({})", b.file_count, human_bytes(b.total_bytes));
    println!("TrackedProcs:     {}", b.process_count);
    println!("AutoDelete:       {}", b.auto_delete);
    println!("DropAdminRights:  {}", b.drop_admin_rights);
    println!("PrivacyMode:      {}", b.privacy_mode);
    println!("AppCompartment:   {}", b.app_compartment);
    println!("BlockNetwork:     {}", b.block_network_files);
    println!("CopyLimitKb:      {}", policy.profile.copy_limit_kb);
    if !policy.active_templates().is_empty() {
        println!("Templates:        {}", policy.active_templates().join(", "));
    }
    Ok(0)
}

fn cmd_status(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let as_json = args.iter().any(|a| a == "--json");
    let mgr = BoxManager::open(config_path)?;
    let boxes = mgr.list_boxes();
    let procs = mgr.state().load();
    let drv_status = probe_driver_status();

    if as_json {
        println!(
            "{{\"version\":\"{}\",\"abi\":\"0x{:08X}\",\"config\":\"{}\",\"config_exists\":{},\"boxes\":{},\"tracked_processes\":{},\"driver\":{}}}",
            json_escape(RUSTBOXIE_VERSION),
            SBIE_ABI_VERSION,
            json_escape(&mgr.config_path.to_string_lossy()),
            mgr.config_path.exists(),
            boxes.len(),
            procs.len(),
            drv_status.json(),
        );
        return Ok(0);
    }

    println!("RustBoxie:        v{RUSTBOXIE_VERSION} (ABI 0x{SBIE_ABI_VERSION:08X})");
    println!(
        "Config:           {} ({})",
        mgr.config_path.display(),
        if mgr.config_path.exists() {
            "found"
        } else {
            "defaults"
        }
    );
    println!("StateDir:         {}", mgr.state_dir.display());
    println!("Sandboxes:        {}", boxes.len());
    println!("TrackedProcs:     {}", procs.len());
    println!("SbieDrv.sys:      {}", drv_status.human());
    Ok(0)
}

fn cmd_config(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let sub = need_arg(args, 0, "config subcommand")?;
    let rest = &args[1..];
    match sub.as_str() {
        "path" => {
            let mgr = BoxManager::open(config_path)?;
            println!("{}", mgr.config_path.display());
            Ok(0)
        }
        "init" => {
            let target = rest
                .first()
                .map(PathBuf::from)
                .or(config_path)
                .unwrap_or_else(BoxManager::default_config_path);
            let cfg = rustboxie_core::box_mgr::default_config();
            cfg.save_file_atomic(&target)?;
            println!("wrote default config to {}", target.display());
            Ok(0)
        }
        "sections" => {
            let mgr = BoxManager::open(config_path)?;
            for sec in &mgr.config.sections {
                println!("{}", sec.name);
            }
            Ok(0)
        }
        "get" => {
            let sec = need_arg(rest, 0, "SECTION")?;
            let key = need_arg(rest, 1, "KEY")?;
            let no_global = rest.iter().any(|a| a == "--no-global");
            let do_expand = rest.iter().any(|a| a == "--expand");
            let mgr = BoxManager::open(config_path)?;
            let vals = mgr.config.get_all(&sec, &key, no_global);
            if vals.is_empty() {
                return Ok(1);
            }
            let ctx = mgr.expand_ctx(&sec);
            let exp = Expander::new(&ctx, Some(&mgr.config));
            for v in vals {
                if do_expand {
                    println!("{}", exp.expand(v));
                } else {
                    println!("{v}");
                }
            }
            Ok(0)
        }
        "set" => {
            let sec = need_arg(rest, 0, "SECTION")?;
            let key = need_arg(rest, 1, "KEY")?;
            let val = need_arg(rest, 2, "VALUE")?;
            let mut mgr = BoxManager::open(config_path)?;
            let idx = mgr.config.ensure_section(&sec);
            mgr.config.sections[idx].set(key, val);
            mgr.save_config()?;
            Ok(0)
        }
        "add" => {
            let sec = need_arg(rest, 0, "SECTION")?;
            let key = need_arg(rest, 1, "KEY")?;
            let val = need_arg(rest, 2, "VALUE")?;
            let mut mgr = BoxManager::open(config_path)?;
            let idx = mgr.config.ensure_section(&sec);
            mgr.config.sections[idx].append(key, val);
            mgr.save_config()?;
            Ok(0)
        }
        "del" | "rm" => {
            let sec = need_arg(rest, 0, "SECTION")?;
            let key = need_arg(rest, 1, "KEY")?;
            let val = rest.get(2).map(|s| s.as_str());
            let mut mgr = BoxManager::open(config_path)?;
            let removed = mgr
                .config
                .section_mut(&sec)
                .map(|s| s.remove(&key, val))
                .unwrap_or(0);
            if removed > 0 {
                mgr.save_config()?;
            }
            println!("removed {removed}");
            Ok(0)
        }
        "expand" => {
            let box_name = need_arg(rest, 0, "BOX")?;
            let expr = need_arg(rest, 1, "EXPR")?;
            let mgr = BoxManager::open(config_path)?;
            let ctx = mgr.expand_ctx(&box_name);
            let exp = Expander::new(&ctx, Some(&mgr.config));
            println!("{}", exp.expand(&expr));
            Ok(0)
        }
        "templates" => {
            for t in builtin_templates() {
                println!("{:<24} [{:<8}] {}", t.name, t.class, t.title);
            }
            Ok(0)
        }
        other => Err(Error::Message(format!("unknown config subcommand '{other}'"))),
    }
}

fn cmd_policy(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let box_name = need_arg(args, 0, "BOX")?;
    let kind = need_arg(args, 1, "file|key|ipc|winclass|net|drive")?;
    let target = need_arg(args, 2, "TARGET")?;
    let mgr = BoxManager::open(config_path)?;
    let policy = mgr.resolve_policy(&box_name);
    let label = match kind.to_ascii_lowercase().as_str() {
        "file" => access_label(policy.eval_file_access(&target)),
        "key" | "reg" | "registry" => access_label(policy.eval_key_access(&target)),
        "ipc" => access_label(policy.eval_ipc_access(&target)),
        "winclass" | "win" => access_label(policy.eval_win_class(&target)),
        "drive" => {
            let ch = rustboxie_conf::extract_drive_letter(&target)
                .or_else(|| match rustboxie_conf::parse_drive_spec(&target) {
                    Some(rustboxie_conf::DriveSpec::Letter(b)) => Some(b),
                    _ => None,
                })
                .ok_or_else(|| Error::Message("drive target must be like D, D:, or D:\\".into()))?;
            access_label(policy.eval_drive_access(ch as char))
        }
        "net" | "network" => match policy.eval_network_access(&target) {
            rustboxie_conf::NetworkDecision::Allow => "ALLOW",
            rustboxie_conf::NetworkDecision::Deny => "DENY",
        },
        _ => {
            return Err(Error::Message(
                "kind must be file, key, ipc, winclass, net, or drive".into(),
            ))
        }
    };
    println!("{label}");
    Ok(0)
}

fn format_drive_rule_val(spec: rustboxie_conf::DriveSpec) -> String {
    match spec {
        rustboxie_conf::DriveSpec::All => "*".to_string(),
        rustboxie_conf::DriveSpec::Letter(b) => format!("{}:\\", b as char),
    }
}

fn cmd_drive(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let box_name = need_arg(args, 0, "BOX")?;
    let action = need_arg(args, 1, "allow|readonly|deny|remove|list")?;
    let mut mgr = BoxManager::open(config_path)?;
    if mgr.config.section(&box_name).is_none() {
        return Err(Error::BoxNotFound(box_name));
    }

    match action.to_ascii_lowercase().as_str() {
        "list" | "ls" => {
            let policy = mgr.resolve_policy(&box_name);
            println!("Hard-drive access rules for [{box_name}]:");
            println!(
                "  AllowHardDrives = {}",
                if policy.profile.allow_hard_drives { "y" } else { "n" }
            );
            let show_list = |label: &str, all: bool, items: &[u8]| {
                if all {
                    println!("  {label} = *");
                } else if !items.is_empty() {
                    let s = items
                        .iter()
                        .map(|&b| format!("{}:\\", b as char))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!("  {label} = {s}");
                }
            };
            show_list("OpenDrive", false, policy.open_drives());
            show_list("ReadDrive", policy.all_read_drives(), policy.read_drives());
            show_list("ClosedDrive", policy.all_closed_drives(), policy.closed_drives());
            if !policy.profile.allow_hard_drives
                && policy.open_drives().is_empty()
                && !policy.all_read_drives()
                && policy.read_drives().is_empty()
                && !policy.all_closed_drives()
                && policy.closed_drives().is_empty()
            {
                println!("  (none — all hard drives use copy-on-write sandbox redirection)");
            }
            Ok(0)
        }
        "allow" | "open" | "rw" | "readonly" | "ro" | "deny" | "block" | "close" => {
            let raw = need_arg(args, 2, "DRIVE|all")?;
            let spec = rustboxie_conf::parse_drive_spec(&raw).ok_or_else(|| {
                Error::Message(format!(
                    "invalid drive '{raw}' (use e.g. D, D:, D:\\, or all)"
                ))
            })?;
            let val = format_drive_rule_val(spec);
            let act_l = action.to_ascii_lowercase();
            let desc = {
                let sec = mgr.config.section_mut(&box_name).unwrap();
                // Clear any conflicting rule for the exact same drive first.
                for key in ["OpenDrive", "ReadDrive", "ClosedDrive"] {
                    sec.remove(key, Some(&val));
                    if let rustboxie_conf::DriveSpec::Letter(b) = spec {
                        let short = format!("{}:", b as char);
                        let bare = (b as char).to_string();
                        sec.remove(key, Some(&short));
                        sec.remove(key, Some(&bare));
                    }
                }
                match (act_l.as_str(), spec) {
                    ("allow" | "open" | "rw", rustboxie_conf::DriveSpec::All) => {
                        sec.set("AllowHardDrives", "y");
                        "ALLOW_DIRECT (all fixed hard drives)"
                    }
                    ("allow" | "open" | "rw", _) => {
                        sec.append("OpenDrive", &val);
                        "ALLOW_DIRECT"
                    }
                    ("readonly" | "ro", _) => {
                        sec.append("ReadDrive", &val);
                        "READ_ONLY"
                    }
                    _ => {
                        sec.append("ClosedDrive", &val);
                        "DENY"
                    }
                }
            };
            mgr.save_config()?;
            println!("[{box_name}] drive {val} -> {desc}");
            println!("note: run with '--inject' (rustboxie_hook.dll) to enforce drive rules for redirected Win32 calls; AppContainer/Low-IL processes still obey Windows ACLs.");
            Ok(0)
        }
        "remove" | "rm" | "del" => {
            let raw = need_arg(args, 2, "DRIVE|all")?;
            let spec = rustboxie_conf::parse_drive_spec(&raw).ok_or_else(|| {
                Error::Message(format!(
                    "invalid drive '{raw}' (use e.g. D, D:, D:\\, or all)"
                ))
            })?;
            match spec {
                rustboxie_conf::DriveSpec::All => {
                    let sec = mgr.config.section_mut(&box_name).unwrap();
                    sec.remove("AllowHardDrives", None);
                    for key in ["OpenDrive", "ReadDrive", "ClosedDrive"] {
                        sec.remove(key, Some("*"));
                    }
                    println!("[{box_name}] removed all wildcard hard-drive rules");
                }
                rustboxie_conf::DriveSpec::Letter(b) => {
                    let full = format!("{}:\\", b as char);
                    let short = format!("{}:", b as char);
                    let bare = (b as char).to_string();
                    let sec = mgr.config.section_mut(&box_name).unwrap();
                    for key in ["OpenDrive", "ReadDrive", "ClosedDrive"] {
                        sec.remove(key, Some(&full));
                        sec.remove(key, Some(&short));
                        sec.remove(key, Some(&bare));
                    }
                    println!("[{box_name}] removed hard-drive rules for {full}");
                }
            }
            mgr.save_config()?;
            Ok(0)
        }
        other => Err(Error::Message(format!(
            "unknown drive action '{other}' (expected allow, readonly, deny, remove, or list)"
        ))),
    }
}

fn access_label(decision: AccessDecision) -> &'static str {
    match decision {
        AccessDecision::Redirect => "REDIRECT",
        AccessDecision::AllowDirect => "ALLOW_DIRECT",
        AccessDecision::ReadOnly => "READ_ONLY",
        AccessDecision::WriteOnly => "WRITE_ONLY",
        AccessDecision::Deny => "DENY",
    }
}

fn cmd_gui() -> Result<i32> {
    let exe_name = if cfg!(windows) {
        "rustboxie_gui.exe"
    } else {
        "rustboxie_gui"
    };
    let candidate = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(exe_name)))
        .unwrap_or_else(|| PathBuf::from(exe_name));
    std::process::Command::new(&candidate).spawn()?;
    Ok(0)
}

fn cmd_svc(args: &[String]) -> Result<i32> {
    let sub = need_arg(args, 0, "start|ping|version|kill-all")?;
    match sub.as_str() {
        "start" => {
            let exe_name = if cfg!(windows) {
                "rustboxie_svc.exe"
            } else {
                "rustboxie_svc"
            };
            let candidate = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join(exe_name)))
                .unwrap_or_else(|| PathBuf::from(exe_name));
            let child = std::process::Command::new(&candidate).spawn()?;
            println!("started rustboxie_svc pid={}", child.id());
            Ok(0)
        }
        "ping" | "version" => {
            #[cfg(windows)]
            {
                let pkt = rustboxie_core::windows::svc::build_ini_get_version_packet();
                let rpl = rustboxie_core::windows::svc::send_request(&pkt)?;
                if rpl.len() >= 12 {
                    let abi = u32::from_le_bytes([rpl[8], rpl[9], rpl[10], rpl[11]]);
                    println!("rustboxie_svc running (ABI 0x{abi:08X})");
                    return Ok(0);
                }
                Err(Error::Message("invalid reply from rustboxie_svc".into()))
            }
            #[cfg(not(windows))]
            {
                Err(Error::Message("svc IPC pipe requires Windows".into()))
            }
        }
        "kill-all" => {
            let box_name = need_arg(args, 1, "BOX")?;
            #[cfg(windows)]
            {
                let pkt = rustboxie_core::windows::svc::build_kill_all_packet(0, &box_name);
                let _ = rustboxie_core::windows::svc::send_request(&pkt)?;
                println!("sent MSGID_PROCESS_KILL_ALL for '{box_name}'");
                Ok(0)
            }
            #[cfg(not(windows))]
            {
                let _ = box_name;
                Err(Error::Message("svc IPC pipe requires Windows".into()))
            }
        }
        other => Err(Error::Message(format!("unknown svc subcommand '{other}'"))),
    }
}

fn cmd_check(config_path: Option<PathBuf>) -> Result<i32> {
    let mgr = BoxManager::open(config_path)?;
    let issues = mgr.config.validate();
    if issues.is_empty() {
        println!(
            "OK: {} ({} sandbox(es), 0 issues)",
            mgr.config_path.display(),
            mgr.config.box_names().len()
        );
        return Ok(0);
    }
    for issue in &issues {
        println!("[{}] [{}] {}", issue.severity, issue.section, issue.message);
    }
    Ok(1)
}

fn cmd_sha256(args: &[String]) -> Result<i32> {
    let path = PathBuf::from(need_arg(args, 0, "FILE")?);
    let hex = rustboxie_core::sha256_file_hex(&path)?;
    println!("{hex}  {}", path.display());
    Ok(0)
}

fn cmd_verify(args: &[String]) -> Result<i32> {
    let dir = PathBuf::from(need_arg(args, 0, "EXPORT_DIR")?);
    let (ok_count, failed) = BoxManager::verify_export(&dir)?;
    if failed.is_empty() {
        println!("OK: verified {ok_count} file(s) in {}", dir.display());
        Ok(0)
    } else {
        for f in &failed {
            eprintln!("FAILED: {f}");
        }
        Err(Error::Message(format!(
            "{} file(s) failed SHA-256 verification ({ok_count} passed)",
            failed.len()
        )))
    }
}

fn cmd_start_compat(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let box_name = args[0]
        .strip_prefix("/box:")
        .unwrap_or("DefaultBox")
        .to_string();
    let rest = &args[1..];
    if rest.first().map(|s| s.as_str()) == Some("/terminate") {
        return cmd_kill(&["--box".to_string(), box_name], config_path);
    }
    if rest.is_empty() {
        return Err(Error::Message("/box:<BOX> requires a program or /terminate".into()));
    }
    let mut forwarded = vec!["--box".to_string(), box_name, "--".to_string()];
    forwarded.extend_from_slice(rest);
    cmd_run(&forwarded, config_path)
}

fn cmd_kill_all_boxes(config_path: Option<PathBuf>) -> Result<i32> {
    let mgr = BoxManager::open(config_path)?;
    let items = mgr.state().load();
    let mut killed = 0usize;
    #[cfg(windows)]
    for p in &items {
        if rustboxie_core::windows::process::kill_pid(p.pid).is_ok() {
            killed += 1;
        }
    }
    #[cfg(not(windows))]
    let _ = (&items, &mut killed);
    let _ = mgr.state().save(&[]);
    println!("terminated {killed} process(es) across all sandboxes");
    Ok(0)
}

fn cmd_recover(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let box_name = need_arg(args, 0, "BOX")?;
    let apply = args.iter().any(|a| a == "--apply");
    let overwrite = args.iter().any(|a| a == "--overwrite");
    let include_ignored = args.iter().any(|a| a == "--include-ignored");
    let dest = args
        .iter()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .map(PathBuf::from);

    let mgr = BoxManager::open(config_path)?;
    let paths = mgr.resolve_paths(&box_name);
    let policy = mgr.resolve_policy(&box_name);

    if !apply {
        let entries = recovery::scan_recoverable(&paths.file_root, Some(&policy))?;
        if entries.is_empty() {
            println!("no recoverable files in '{box_name}'");
            return Ok(0);
        }
        for e in &entries {
            println!(
                "{:<10} {:<8} {}",
                human_bytes(e.size_bytes),
                if e.ignored { "ignored" } else { "ready" },
                e.relative_path.display()
            );
        }
        println!("({} files; pass --apply <DEST> to recover)", entries.len());
        return Ok(0);
    }

    let dest = dest.ok_or_else(|| Error::Message("recover --apply requires a DEST directory".into()))?;
    let report = recovery::recover_to_dir(
        &paths.file_root,
        &dest,
        Some(&policy),
        overwrite,
        include_ignored,
    )?;
    println!(
        "recovered {} file(s), skipped {} -> {}",
        report.recovered,
        report.skipped,
        dest.display()
    );
    Ok(0)
}

fn cmd_snapshot(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let sub = need_arg(args, 0, "create|list|restore|delete")?;
    let box_name = need_arg(args, 1, "BOX")?;
    let mgr = BoxManager::open(config_path)?;
    let paths = mgr.resolve_paths(&box_name);
    let snaps = mgr.snapshots(&box_name);

    match sub.as_str() {
        "create" => {
            let name = need_arg(args, 2, "NAME")?;
            let info = snaps.create(&paths.file_root, &name)?;
            println!(
                "created snapshot '{}' ({} files, {})",
                info.name,
                info.file_count,
                human_bytes(info.total_bytes)
            );
            Ok(0)
        }
        "list" | "ls" => {
            let list = snaps.list()?;
            if list.is_empty() {
                println!("no snapshots for '{box_name}'");
                return Ok(0);
            }
            for s in list {
                println!(
                    "{:<20} {:<10} {}",
                    s.name,
                    human_bytes(s.total_bytes),
                    s.file_count
                );
            }
            Ok(0)
        }
        "restore" => {
            let name = need_arg(args, 2, "NAME")?;
            snaps.restore(&paths.file_root, &name)?;
            println!("restored '{box_name}' from snapshot '{name}'");
            Ok(0)
        }
        "delete" | "rm" => {
            let name = need_arg(args, 2, "NAME")?;
            snaps.delete(&name)?;
            println!("deleted snapshot '{name}'");
            Ok(0)
        }
        other => Err(Error::Message(format!("unknown snapshot subcommand '{other}'"))),
    }
}

fn cmd_ps(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let as_json = args.iter().any(|a| a == "--json");
    let mut box_filter: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--box" || args[i] == "-b" {
            box_filter = Some(need_arg(args, i + 1, "--box")?);
            i += 2;
        } else {
            i += 1;
        }
    }

    let mgr = BoxManager::open(config_path)?;
    let mut items = mgr.state().load();
    if let Some(ref bf) = box_filter {
        items.retain(|p| p.box_name.eq_ignore_ascii_case(bf));
    }

    #[cfg(windows)]
    {
        items.retain(|p| rustboxie_core::windows::process::is_pid_alive(p.pid));
        let _ = mgr.state().save(&items);
    }

    if as_json {
        print!("[");
        for (idx, p) in items.iter().enumerate() {
            if idx > 0 {
                print!(",");
            }
            print!(
                "{{\"pid\":{},\"box\":\"{}\",\"mode\":\"{}\",\"image\":\"{}\"}}",
                p.pid,
                json_escape(&p.box_name),
                json_escape(&p.mode),
                json_escape(&p.image),
            );
        }
        println!("]");
        return Ok(0);
    }

    if items.is_empty() {
        println!("no active tracked sandbox processes");
        return Ok(0);
    }
    println!("{:<8} {:<16} {:<16} {}", "PID", "BOX", "MODE", "IMAGE");
    for p in items {
        println!("{:<8} {:<16} {:<16} {}", p.pid, p.box_name, p.mode, p.image);
    }
    Ok(0)
}

fn cmd_kill(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    if args.first().map(|s| s.as_str()) == Some("--box") {
        let box_name = need_arg(args, 1, "BOX")?;
        let mgr = BoxManager::open(config_path)?;
        let items: Vec<_> = mgr
            .state()
            .load()
            .into_iter()
            .filter(|p| p.box_name.eq_ignore_ascii_case(&box_name))
            .collect();
        let mut killed = 0usize;
        #[cfg(windows)]
        for p in &items {
            if rustboxie_core::windows::process::kill_pid(p.pid).is_ok() {
                killed += 1;
            }
        }
        #[cfg(not(windows))]
        let _ = (&items, &mut killed);
        let _ = mgr.state().remove_box(&box_name);
        println!("terminated {killed} process(es) in '{box_name}'");
        return Ok(0);
    }

    let pid_s = need_arg(args, 0, "PID")?;
    let pid: u32 = pid_s
        .parse()
        .map_err(|_| Error::Message(format!("invalid PID '{pid_s}'")))?;
    #[cfg(windows)]
    {
        rustboxie_core::windows::process::kill_pid(pid)?;
        println!("terminated pid {pid}");
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err(Error::Message("kill by PID requires Windows".into()))
    }
}

fn cmd_suspend(args: &[String]) -> Result<i32> {
    let pid_s = need_arg(args, 0, "PID")?;
    let pid: u32 = pid_s
        .parse()
        .map_err(|_| Error::Message(format!("invalid PID '{pid_s}'")))?;
    #[cfg(windows)]
    {
        rustboxie_core::windows::process::suspend_pid(pid)?;
        println!("suspended pid {pid}");
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err(Error::Message("suspend requires Windows".into()))
    }
}

fn cmd_resume(args: &[String]) -> Result<i32> {
    let pid_s = need_arg(args, 0, "PID")?;
    let pid: u32 = pid_s
        .parse()
        .map_err(|_| Error::Message(format!("invalid PID '{pid_s}'")))?;
    #[cfg(windows)]
    {
        rustboxie_core::windows::process::resume_pid(pid)?;
        println!("resumed pid {pid}");
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err(Error::Message("resume requires Windows".into()))
    }
}

fn cmd_driver(args: &[String]) -> Result<i32> {
    let sub = need_arg(args, 0, "ping|version|ps|paths|reload|monitor|unload")?;
    #[cfg(not(windows))]
    {
        Err(Error::Message(format!(
            "driver '{sub}' requires Windows (SbieDrv.sys IOCTL bridge)"
        )))
    }
    #[cfg(windows)]
    {
        let drv = rustboxie_core::windows::driver::DriverClient::open()?;
        match sub.as_str() {
            "ping" | "version" => {
                let v = drv.get_version()?;
                println!("SbieDrv v{} (ABI 0x{:08X})", v.version, v.abi_version);
                Ok(0)
            }
            "ps" => {
                let box_name = args.get(1).map(|s| s.as_str());
                let pids = drv.enum_processes(box_name, false)?;
                for pid in pids {
                    println!("{pid}");
                }
                Ok(0)
            }
            "paths" => {
                let box_name = need_arg(args, 1, "BOX")?;
                let (f, k, i) = drv.query_box_paths(&box_name)?;
                println!("FilePath: {f}");
                println!("KeyPath:  {k}");
                println!("IpcPath:  {i}");
                Ok(0)
            }
            "reload" => {
                drv.reload_conf(0)?;
                println!("reloaded SbieDrv configuration");
                Ok(0)
            }
            "monitor" => {
                let enable = args.get(1).map(|s| s == "on" || s == "1").unwrap_or(true);
                let flag = drv.set_monitor_control(enable)?;
                println!("monitor={flag}");
                Ok(0)
            }
            "unload" => {
                drv.unload_driver()?;
                println!("requested SbieDrv unload");
                Ok(0)
            }
            other => Err(Error::Message(format!("unknown driver subcommand '{other}'"))),
        }
    }
}

fn cmd_export(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let box_name = need_arg(args, 0, "BOX")?;
    let dest = PathBuf::from(need_arg(args, 1, "DEST_DIR")?);
    let mgr = BoxManager::open(config_path)?;
    let (files, bytes) = mgr.export_box(&box_name, &dest)?;
    println!(
        "exported '{box_name}' ({files} files, {}) -> {}",
        human_bytes(bytes),
        dest.display()
    );
    Ok(0)
}

fn cmd_import(args: &[String], config_path: Option<PathBuf>) -> Result<i32> {
    let box_name = need_arg(args, 0, "BOX")?;
    let src = PathBuf::from(need_arg(args, 1, "SRC_DIR")?);
    let mut mgr = BoxManager::open(config_path)?;
    let (files, bytes) = mgr.import_box(&box_name, &src)?;
    println!(
        "imported '{box_name}' ({files} files, {}) <- {}",
        human_bytes(bytes),
        src.display()
    );
    Ok(0)
}

fn need_arg(args: &[String], idx: usize, label: &str) -> Result<String> {
    args.get(idx)
        .cloned()
        .ok_or_else(|| Error::Message(format!("missing argument: {label}")))
}

#[allow(dead_code)]
enum DriverProbe {
    #[cfg(windows)]
    Running(String, u32),
    NotRunning,
    UnsupportedPlatform,
}

impl DriverProbe {
    fn human(&self) -> String {
        match self {
            #[cfg(windows)]
            DriverProbe::Running(v, abi) => format!("running v{v} (ABI 0x{abi:08X})"),
            DriverProbe::NotRunning => "not running (using native user-mode isolation)".to_string(),
            DriverProbe::UnsupportedPlatform => "unavailable on non-Windows host".to_string(),
        }
    }

    fn json(&self) -> String {
        match self {
            #[cfg(windows)]
            DriverProbe::Running(v, abi) => {
                format!(
                    "{{\"running\":true,\"version\":\"{}\",\"abi\":\"0x{:08X}\"}}",
                    json_escape(v),
                    abi
                )
            }
            DriverProbe::NotRunning => "{\"running\":false}".to_string(),
            DriverProbe::UnsupportedPlatform => "{\"running\":false,\"platform\":\"non-windows\"}".to_string(),
        }
    }
}

fn probe_driver_status() -> DriverProbe {
    #[cfg(windows)]
    {
        if let Ok(drv) = rustboxie_core::windows::driver::DriverClient::open() {
            if let Ok(v) = drv.get_version() {
                return DriverProbe::Running(v.version, v.abi_version);
            }
        }
        DriverProbe::NotRunning
    }
    #[cfg(not(windows))]
    {
        let _ = DriverProbe::NotRunning;
        DriverProbe::UnsupportedPlatform
    }
}
