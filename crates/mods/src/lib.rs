//! Fabric mod management: `fabric.mod.json` inspection, version predicates,
//! dependency/conflict checks, local installation, enable/disable, updates and
//! Modrinth / CurseForge API integration.

pub mod curseforge;
pub mod fabric_json;
pub mod manager;
pub mod modrinth;
pub mod version;

pub use curseforge::{CurseForgeClient, CurseForgeFile};
pub use fabric_json::{parse_mod_jar, ModMetadata};
pub use manager::{
    check_dependencies, ModManager, ModSource, DependencyReport, DepIssue, DepIssueKind,
};
pub use modrinth::{ModrinthClient, ModrinthProjectVersion, ModrinthSearchHit, ModrinthVersionFile};
pub use version::{compare_versions, matches_predicate};
