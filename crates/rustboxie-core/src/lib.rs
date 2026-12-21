//! RustBoxie core engine: box lifecycle, file recovery, snapshots, process tracking,
//! native Windows isolation backend, and SbieDrv/SbieSvc compatibility bridges.

pub mod box_mgr;
pub mod error;
pub mod manifest;
pub mod recovery;
pub mod snapshot;

#[cfg(windows)]
pub mod windows;

#[cfg(not(windows))]
pub mod sys_stub;

pub use box_mgr::{BoxInfo, BoxManager, BoxPaths, RunOptions, RunResult};
pub use error::{Error, Result};
pub use manifest::{TrackedProcess, RuntimeState};
pub use recovery::{RecoveryEntry, RecoveryReport};
pub use snapshot::{SnapshotInfo, SnapshotManager};
