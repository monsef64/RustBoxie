//! Zero-dependency compact error type.

use std::fmt;
use std::io;

use rustboxie_conf::IniError;
use rustboxie_proto::{ntstatus_message, NtStatus};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Ini(IniError),
    InvalidBoxName(String),
    BoxNotFound(String),
    BoxDisabled(String),
    AlreadyExists(String),
    PathTraversal(String),
    Driver(NtStatus),
    Win32(u32, String),
    Message(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "IO error: {e}"),
            Error::Ini(e) => write!(f, "config error: {e}"),
            Error::InvalidBoxName(n) => write!(
                f,
                "invalid box name '{n}': must be 1..={} ASCII alphanumeric or '_' characters",
                rustboxie_proto::BOXNAME_MAX_LEN
            ),
            Error::BoxNotFound(n) => write!(f, "sandbox '{n}' not found"),
            Error::BoxDisabled(n) => write!(f, "sandbox '{n}' is disabled"),
            Error::AlreadyExists(s) => write!(f, "already exists: {s}"),
            Error::PathTraversal(s) => write!(f, "blocked unsafe path traversal: {s}"),
            Error::Driver(st) => write!(
                f,
                "SbieDrv returned 0x{:08X} ({})",
                *st as u32,
                ntstatus_message(*st)
            ),
            Error::Win32(code, ctx) => write!(f, "Win32 error {code} during {ctx}"),
            Error::Message(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<IniError> for Error {
    fn from(e: IniError) -> Self {
        Error::Ini(e)
    }
}
