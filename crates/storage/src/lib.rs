//! Distributed storage for HORIZON.
//!
//! Every instance consists of twelve independent component stores placed in
//! separate base roots. Immutable artifacts (libraries, assets, client jar,
//! Fabric profile artifacts) are content-addressed in a global object pool and
//! materialized into instance stores as read-only hard links (copy-on-write) or
//! verified copies where hard links are not supported.

pub mod layout;
pub mod manager;
pub mod object_store;
pub mod store;

pub use manager::{StorageManager, StorageVerification, StoreVerification};
pub use object_store::ObjectStore;
pub use store::{
    load_manifest, refresh_manifest, scan_store_files, store_manifest_path, verify_store,
    FileEntry, StoreManifest, StoreManifestFormat, VerifyReport,
};
