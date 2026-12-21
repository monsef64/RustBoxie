//! Zero-dependency RustBoxie.ini configuration and policy engine.

pub mod expand;
pub mod ini;
pub mod pattern;
pub mod policy;
pub mod templates;

pub use expand::{ExpandContext, Expander};
pub use ini::{ConfigIssue, IniConfig, IniEncoding, IniError, IniSection, IniSetting};
pub use pattern::{matches_glob, matches_path_rule, Pattern};
pub use policy::{
    extract_drive_letter, parse_drive_spec, AccessDecision, BoxPolicy, BoxSecurityProfile,
    DriveSpec, NetworkDecision,
};
pub use templates::builtin_templates;
