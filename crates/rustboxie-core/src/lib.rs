//! RustBoxie core engine: box lifecycle, file recovery, snapshots, process tracking,
//! native Windows isolation backend, and SbieDrv/SbieSvc compatibility bridges.

pub mod box_mgr;
pub mod error;
pub mod manifest;
pub mod path_xlat;
pub mod recovery;
pub mod sha256;
pub mod snapshot;

#[cfg(windows)]
pub mod windows;

#[cfg(not(windows))]
pub mod sys_stub;

pub use box_mgr::{BoxInfo, BoxManager, BoxPaths, RunOptions, RunResult};
pub use error::{Error, Result};
pub use manifest::{RuntimeState, TrackedProcess};
pub use path_xlat::translate_to_sandbox;
pub use recovery::{RecoveryEntry, RecoveryReport};
pub use sha256::{sha256_bytes, sha256_file_hex, sha256_hex, Sha256};
pub use snapshot::{SnapshotInfo, SnapshotManager};
