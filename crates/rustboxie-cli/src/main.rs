//! RustBoxie CLI entry point — fast, compact, zero external dependencies.

mod commands;
mod output;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let raw: Vec<String> = env::args().skip(1).collect();
    if raw.is_empty() {
        commands::print_help();
        return ExitCode::SUCCESS;
    }

    // Extract global `--config <path>` before dispatching.
    let mut config_path: Option<PathBuf> = None;
    let mut args = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == "--config" {
            if let Some(p) = raw.get(i + 1) {
                config_path = Some(PathBuf::from(p));
                i += 2;
                continue;
            }
            eprintln!("error: --config requires a file path");
            return ExitCode::from(2);
        }
        if raw[i] == "--" {
            args.extend_from_slice(&raw[i..]);
            break;
        }
        args.push(raw[i].clone());
        i += 1;
    }

    if args.is_empty() {
        commands::print_help();
        return ExitCode::SUCCESS;
    }

    match commands::dispatch(&args, config_path) {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
