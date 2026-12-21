//! Cross-platform non-Windows runner for unit tests and CLI development/testing.
//! Redirects HOME / XDG_* / TMPDIR into the sandbox `FileRoot`.

use std::process::{Command, Stdio};

use rustboxie_conf::BoxPolicy;

use crate::box_mgr::{BoxPaths, RunOptions, RunResult};
use crate::error::Result;

pub fn launch_sandboxed(
    opts: &RunOptions,
    _policy: &BoxPolicy,
    paths: &BoxPaths,
) -> Result<RunResult> {
    let mut cmd = Command::new(&opts.program);
    cmd.args(&opts.args)
        .env("HOME", &paths.user_dir)
        .env("XDG_CONFIG_HOME", &paths.appdata_dir)
        .env("XDG_DATA_HOME", &paths.local_appdata_dir)
        .env("XDG_CACHE_HOME", &paths.local_appdata_dir)
        .env("TMPDIR", &paths.temp_dir)
        .env("TEMP", &paths.temp_dir)
        .env("TMP", &paths.temp_dir)
        .env("RUSTBOXIE_BOX", &opts.box_name)
        .env("RUSTBOXIE_ROOT", &paths.file_root);

    for (k, v) in &opts.env_overrides {
        cmd.env(k, v);
    }
    if let Some(ref wd) = opts.workdir {
        cmd.current_dir(wd);
    } else {
        cmd.current_dir(&paths.user_dir);
    }

    if opts.wait {
        let status = cmd.status()?;
        Ok(RunResult {
            pid: 0,
            box_name: opts.box_name.clone(),
            mode: "env-isolated".to_string(),
            exit_code: status.code(),
        })
    } else {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let child = cmd.spawn()?;
        Ok(RunResult {
            pid: child.id(),
            box_name: opts.box_name.clone(),
            mode: "env-isolated".to_string(),
            exit_code: None,
        })
    }
}
