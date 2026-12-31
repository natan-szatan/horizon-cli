//! Instance lifecycle management: creation of distributed instances,
//! installation/migration of Minecraft + Fabric, launch plans, cloning,
//! encrypted backups and restores.

pub mod backup;
pub mod install;
pub mod manager;

pub use backup::{BackupInfo, RestoreReport};
pub use install::{InstallSummary, InstalledManifest, LaunchPlan};
pub use manager::{CreateOptions, DeleteReport, InstanceManager};
