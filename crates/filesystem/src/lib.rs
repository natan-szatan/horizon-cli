//! Virtual Filesystem layer for HORIZON.
//!
//! * FUSE3 (pure-Rust fuser session, no libfuse headers required) exposes one
//!   logical game directory per instance, mapping every logical top-level path
//!   onto its independent component store. Private stores (worlds, observed
//!   logs) are transparently encrypted/decrypted with HENC on a per-chunk basis.
//! * When FUSE is unavailable, a reported compatibility workspace is used
//!   instead: plain stores are symlinked, encrypted stores are materialized in
//!   an ephemeral runtime directory and synchronized back at session end.

pub mod compat;
pub mod fuse_fs;
pub mod manager;
pub mod mapping;

pub use compat::{CompatFinishReport, CompatWorkspace};
pub use fuse_fs::{fuse_prereqs, mount_fuse, unmount_fuse_path, HorizonFuse, MountedFuse};
pub use manager::{
    find_mount_info, find_orphan_staging, list_mounts, mount_info_path, mount_instance,
    recover_stale_mount, refresh_instance_manifests, remove_mount_info, ActiveMount, MountInfo,
};
pub use mapping::{LayoutMap, ResolvedPath, StoreMount};
