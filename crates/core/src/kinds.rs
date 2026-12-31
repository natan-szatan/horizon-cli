use crate::error::HorizonError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// The twelve independent component stores every HORIZON instance owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComponentKind {
    Mods,
    Config,
    ResourcePacks,
    Shaders,
    Worlds,
    Libraries,
    Assets,
    Runtime,
    Fabric,
    Metadata,
    Logs,
    Backups,
}

impl ComponentKind {
    pub const ALL: [ComponentKind; 12] = [
        ComponentKind::Mods,
        ComponentKind::Config,
        ComponentKind::ResourcePacks,
        ComponentKind::Shaders,
        ComponentKind::Worlds,
        ComponentKind::Libraries,
        ComponentKind::Assets,
        ComponentKind::Runtime,
        ComponentKind::Fabric,
        ComponentKind::Metadata,
        ComponentKind::Logs,
        ComponentKind::Backups,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            ComponentKind::Mods => "mods",
            ComponentKind::Config => "config",
            ComponentKind::ResourcePacks => "resourcepacks",
            ComponentKind::Shaders => "shaders",
            ComponentKind::Worlds => "worlds",
            ComponentKind::Libraries => "libraries",
            ComponentKind::Assets => "assets",
            ComponentKind::Runtime => "runtime",
            ComponentKind::Fabric => "fabric",
            ComponentKind::Metadata => "metadata",
            ComponentKind::Logs => "logs",
            ComponentKind::Backups => "backups",
        }
    }

    /// Logical directory name exposed to Minecraft through the VFS.
    /// `None` for components that are never mounted into the game directory.
    pub fn logical_mount(&self) -> Option<&'static str> {
        match self {
            ComponentKind::Mods => Some("mods"),
            ComponentKind::Config => Some("config"),
            ComponentKind::ResourcePacks => Some("resourcepacks"),
            ComponentKind::Shaders => Some("shaderpacks"),
            ComponentKind::Worlds => Some("saves"),
            ComponentKind::Libraries => Some("libraries"),
            ComponentKind::Assets => Some("assets"),
            ComponentKind::Runtime => None, // natives subdir is mounted explicitly
            ComponentKind::Fabric => Some(".fabric"),
            ComponentKind::Metadata => None, // generic fallback for game root
            ComponentKind::Logs => Some("logs"),
            ComponentKind::Backups => None,
        }
    }

    /// Private stores are encrypted at rest by default.
    pub fn encrypted_by_default(&self) -> bool {
        matches!(
            self,
            ComponentKind::Worlds | ComponentKind::Logs | ComponentKind::Backups
        )
    }

    /// Human readable description used in reports.
    pub fn description(&self) -> &'static str {
        match self {
            ComponentKind::Mods => "Fabric mod JAR files",
            ComponentKind::Config => "mod and game configuration (config/)",
            ComponentKind::ResourcePacks => "resource packs (resourcepacks/)",
            ComponentKind::Shaders => "shader packs (shaderpacks/)",
            ComponentKind::Worlds => "world saves (saves/) - encrypted at rest",
            ComponentKind::Libraries => "Minecraft and Fabric libraries (libraries/)",
            ComponentKind::Assets => "Minecraft asset objects and indexes (assets/)",
            ComponentKind::Runtime => "Java runtime and extracted natives",
            ComponentKind::Fabric => "Fabric loader data (.fabric/)",
            ComponentKind::Metadata => "instance manifest, settings and generic game root files",
            ComponentKind::Logs => "HLOG sessions and observed game logs - encrypted at rest",
            ComponentKind::Backups => "encrypted instance backups",
        }
    }
}

impl fmt::Display for ComponentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ComponentKind {
    type Err = HorizonError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase();
        let norm = norm.replace(['-', '_'], "");
        let kind = match norm.as_str() {
            "mods" | "mod" => ComponentKind::Mods,
            "config" | "configs" | "configuration" => ComponentKind::Config,
            "resourcepacks" | "resourcepack" | "resources" => ComponentKind::ResourcePacks,
            "shaders" | "shaderspacks" | "shaderpacks" | "shaderpack" => ComponentKind::Shaders,
            "worlds" | "saves" | "world" => ComponentKind::Worlds,
            "libraries" | "library" => ComponentKind::Libraries,
            "assets" | "asset" => ComponentKind::Assets,
            "runtime" | "java" => ComponentKind::Runtime,
            "fabric" => ComponentKind::Fabric,
            "metadata" | "meta" => ComponentKind::Metadata,
            "logs" | "log" => ComponentKind::Logs,
            "backups" | "backup" => ComponentKind::Backups,
            _ => {
                return Err(HorizonError::InvalidInput(format!(
                    "unknown component kind: {s} (expected one of: mods, config, resourcepacks, shaders, worlds, libraries, assets, runtime, fabric, metadata, logs, backups)"
                )))
            }
        };
        Ok(kind)
    }
}
