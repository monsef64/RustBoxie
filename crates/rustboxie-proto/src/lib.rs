//! Zero-dependency Sandboxie v5.74.2 ABI, IOCTL, IPC message IDs, and wire types.
//!
//! All constants match the upstream Sandboxie `core/drv/api_defs.h`, `core/drv/api_flags.h`,
//! `core/svc/msgids.h`, and `common/my_version.h` definitions so RustBoxie can interoperate
//! directly with an installed `SbieDrv.sys` driver and `SbieSvc.exe` service.

pub mod api;
pub mod flags;
pub mod msgids;
pub mod status;
pub mod version;

pub use api::*;
pub use flags::*;
pub use msgids::*;
pub use status::*;
pub use version::*;
