//! Durable central registry for HORIZON.
//!
//! The registry stores metadata only (identifiers, paths to independent stores,
//! checksums, versions, dependencies, encryption info, installation state).
//! It never stores instance payload files.

pub mod db;
pub mod models;

pub use db::Registry;
pub use models::*;
