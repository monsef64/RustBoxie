//! Compact built-in Sandboxie templates for instant zero-I/O initialization.

pub struct BuiltinTemplate {
    pub name: &'static str,
    pub title: &'static str,
    pub class: &'static str,
    pub rules: &'static [(&'static str, &'static str)],
}

const TEMPLATES: &[BuiltinTemplate] = &[
    BuiltinTemplate {
        name: "WindowsExplorer",
        title: "Windows Explorer Integration",
        class: "System",
        rules: &[
            ("OpenIpcPath", r"*\BaseNamedObjects*\Shell.*"),
            ("OpenWinClass", "Shell_TrayWnd"),
            ("OpenWinClass", "CabinetWClass"),
        ],
    },
    BuiltinTemplate {
        name: "COM",
        title: "COM / RPC Compatibility",
        class: "System",
        rules: &[
            ("OpenIpcPath", r"\RPC Control\epmapper"),
            ("OpenIpcPath", r"\RPC Control\OLE*"),
        ],
    },
    BuiltinTemplate {
        name: "RpcPortBindings",
        title: "RPC Port Bindings",
        class: "System",
        rules: &[
            ("OpenIpcPath", r"\RPC Control\SbieSvcPort"),
            ("OpenIpcPath", r"\RPC Control\LRPC-*"),
        ],
    },
    BuiltinTemplate {
        name: "SpecialImages",
        title: "Special System Images",
        class: "System",
        rules: &[
            ("LingerProcess", "conhost.exe"),
            ("LingerProcess", "dllhost.exe"),
        ],
    },
    BuiltinTemplate {
        name: "BlockSoftwareUpdaters",
        title: "Block Background Updaters",
        class: "Security",
        rules: &[
            ("ClosedFilePath", r"*\GoogleUpdate.exe"),
            ("ClosedFilePath", r"*\MicrosoftEdgeUpdate.exe"),
        ],
    },
    BuiltinTemplate {
        name: "PrivacyMode",
        title: "Privacy Mode (hide host user profile)",
        class: "Security",
        rules: &[
            ("PrivacyMode", "y"),
            ("ClosedFilePath", "%Personal%"),
            ("ClosedFilePath", "%Desktop%"),
            ("ClosedFilePath", "%AppData%"),
            ("ClosedFilePath", "%Local AppData%"),
        ],
    },
    BuiltinTemplate {
        name: "StrictIsolation",
        title: "Strict Isolation (drop admin, block network files)",
        class: "Security",
        rules: &[
            ("DropAdminRights", "y"),
            ("BlockNetworkFiles", "y"),
            ("PrivacyMode", "y"),
            ("AppCompartment", "y"),
        ],
    },
    BuiltinTemplate {
        name: "AutoRecoverIgnore",
        title: "Ignore temporary files during recovery",
        class: "Misc",
        rules: &[
            ("AutoRecoverIgnore", r"*\*.tmp"),
            ("AutoRecoverIgnore", r"*\*.partial"),
            ("AutoRecoverIgnore", r"*\thumbs.db"),
        ],
    },
];

pub fn builtin_templates() -> &'static [BuiltinTemplate] {
    TEMPLATES
}

pub fn find_template(name: &str) -> Option<&'static BuiltinTemplate> {
    TEMPLATES.iter().find(|t| t.name.eq_ignore_ascii_case(name))
}
