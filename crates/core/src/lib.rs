//! Core primitives shared by every HORIZON crate: errors, identifiers,
//! configuration, paths, atomic filesystem helpers and advisory locks.

pub mod config;
pub mod error;
pub mod fsutil;
pub mod ids;
pub mod kinds;
pub mod lock;
pub mod time;

pub use error::{HorizonError, IoContext, Result};
pub use kinds::ComponentKind;
