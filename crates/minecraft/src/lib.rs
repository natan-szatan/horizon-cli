//! Minecraft Java Edition engine: official version manifest, version JSON,
//! platform rules, library/asset/native resolution, Java runtime management and
//! launch command construction.

pub mod assets;
pub mod install;
pub mod java;
pub mod launch;
pub mod log4j;
pub mod manifest;
pub mod maven;
pub mod rules;
pub mod version;

pub use manifest::{
    fetch_manifest, fetch_version_json, resolve_version_entry, LatestVersions, VersionEntry,
    VersionManifest, MOJANG_MANIFEST_URL,
};
pub use rules::{evaluate_rules, FeatureFlags, OsInfo};
pub use version::{
    Arguments, Artifact, AssetIndexRef, Downloads, FabricProfileJson, JavaVersion, Library,
    LibraryDownloads, LoggingSection, Rule, VersionJson,
};
