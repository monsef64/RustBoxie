//! Native Windows isolation backend and Sandboxie `SbieDrv`/`SbieSvc` bridges.

pub mod appcontainer;
pub mod driver;
pub mod ffi;
pub mod isolation;
pub mod process;
pub mod svc;
