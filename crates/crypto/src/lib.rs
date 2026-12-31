//! Cryptography for HORIZON. No custom primitives: all constructions are built
//! from audited RustCrypto crates (XChaCha20-Poly1305, Argon2id, Ed25519, SHA-2).

pub mod aead;
pub mod file;
pub mod hash;
pub mod kdf;
pub mod keystore;
pub mod sign;

pub use aead::{open, seal, Key32};
pub use file::EncryptedFile;
pub use keystore::{KeyStore, StoreCrypto};
