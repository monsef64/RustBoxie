//! Zero-dependency Sandboxie.ini / Templates.ini configuration and policy engine.

pub mod expand;
pub mod ini;
pub mod pattern;
pub mod policy;
pub mod templates;

pub use expand::{ExpandContext, Expander};
pub use ini::{ConfigIssue, IniConfig, IniEncoding, IniError, IniSection, IniSetting};
pub use pattern::{matches_glob, matches_path_rule, Pattern};
pub use policy::{AccessDecision, BoxPolicy, BoxSecurityProfile, NetworkDecision};
pub use templates::builtin_templates;
