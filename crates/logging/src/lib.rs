//! HLOG – HORIZON's own encrypted binary diagnostic log format.
//!
//! Container layout (all integers little-endian):
//! ```text
//! magic "HLOG1\r\n\0" (8 bytes)
//! header_len (u32)
//! wrapped_key (72 bytes: 24-byte nonce || 32-byte data key + 16-byte tag)
//! header_json (header_len bytes)
//! blocks...
//! ```
//! `wrapped_key = XChaCha20-Poly1305(KEK, nonce, AAD = magic || header_json, data_key)`
//! where KEK is a store key from the keystore or an Argon2id-derived key from a
//! user password. Every block:
//! ```text
//! "HB" | flags(u8) | reserved(u8) | block_index(u64) | plaintext_len(u32) | ciphertext_len(u32) | ciphertext
//! ```
//! Plaintext of a block is a sequence of `u32 length + JSON record` entries,
//! compressed with Zstandard and then encrypted with XChaCha20-Poly1305 using
//! nonce = file nonce_prefix(16) || block_index_be(8) and AAD binding header
//! magic, session id, part, block index and plaintext length.

pub mod reader;
pub mod record;
pub mod writer;

pub use reader::{
    decode_file, decode_session, export_json, export_jsonl, export_text, list_sessions,
    read_header, write_records_to_hlog, HlogDecodeResult, HlogIssue, HlogSessionSummary,
};
pub use record::{LogLevel, LogRecord, RecordSource};
pub use writer::{
    part_file_name, HlogConfig, HlogHeader, HlogKey, HlogWriter, KdfInfo, BLOCK_TARGET_BYTES,
};

pub const MAGIC: &[u8; 8] = b"HLOG1\r\n\0";
pub const BLOCK_MAGIC: &[u8; 2] = b"HB";
pub const FORMAT_VERSION: u32 = 1;
pub const MAX_HEADER_LEN: usize = 64 * 1024;
pub const MAX_BLOCK_PLAIN: u32 = 16 * 1024 * 1024;
pub const MAX_BLOCK_CIPHER: u32 = 20 * 1024 * 1024;
