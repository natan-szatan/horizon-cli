//! HENC: chunked, authenticated, random-access encrypted file format.
//!
//! Layout (little-endian integers):
//! ```text
//! 0..8    magic "HENC1\0\0\0"
//! 8       version (1)
//! 9       flags (0)
//! 10..14  chunk_size (u32)
//! 14..22  plaintext_len (u64)
//! 22..24  extra_len (u16)
//! 24..    extra = prefix[16] || key_id bytes
//! ...     header_tag[16] = XChaCha20-Poly1305(key, header_nonce(prefix), AAD="henc-header-v1", header_prefix)
//! then    chunks: chunk_size+16 bytes each (ciphertext with appended tag)
//! ```
//! Every chunk is padded to `chunk_size` plaintext bytes, encrypted with
//! nonce = prefix[16] || chunk_index_be and AAD binding prefix + index + length.
//! Random access reads/writes touch only the affected chunks.

use crate::aead::{open, seal, Key32};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use crate::keystore::StoreCrypto;
use horizon_core::error::{HorizonError, IoContext, Result};
use rand_core::{OsRng, RngCore};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::Path;

pub const MAGIC: &[u8; 8] = b"HENC1\0\0\0";
pub const VERSION: u8 = 1;
pub const TAG_LEN: usize = 16;
pub const DEFAULT_CHUNK_SIZE: u32 = 32 * 1024;
const HEADER_AAD: &[u8] = b"henc-header-v1";
const CHUNK_AAD_PREFIX: &[u8] = b"henc-chunk-v1";
const FIXED_HEADER: usize = 24;
const MAX_KEY_ID_LEN: usize = 512;
const MAX_CHUNK_SIZE: u32 = 8 * 1024 * 1024;

fn header_nonce(prefix: &[u8; 16]) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    for i in 0..16 {
        nonce[i] = !prefix[i];
    }
    for b in nonce.iter_mut().skip(16) {
        *b = 0xFF;
    }
    nonce
}

fn chunk_nonce(prefix: &[u8; 16], index: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..16].copy_from_slice(prefix);
    nonce[16..].copy_from_slice(&index.to_be_bytes());
    nonce
}

fn chunk_aad(prefix: &[u8; 16], index: u64, plain_len: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(CHUNK_AAD_PREFIX.len() + 16 + 8 + 4);
    aad.extend_from_slice(CHUNK_AAD_PREFIX);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(&index.to_be_bytes());
    aad.extend_from_slice(&plain_len.to_le_bytes());
    aad
}

#[derive(Debug, Clone)]
pub struct HencHeader {
    pub chunk_size: u32,
    pub plaintext_len: u64,
    pub prefix: [u8; 16],
    pub key_id: String,
    pub header_len: usize,
}

fn parse_header(bytes: &[u8]) -> Result<(HencHeader, usize, usize)> {
    if bytes.len() < FIXED_HEADER + 16 + 16 {
        return Err(HorizonError::Crypto("HENC header truncated".into()));
    }
    if &bytes[..8] != MAGIC {
        return Err(HorizonError::Crypto("not a HENC file".into()));
    }
    if bytes[8] != VERSION {
        return Err(HorizonError::Crypto(format!(
            "unsupported HENC version {}",
            bytes[8]
        )));
    }
    if bytes[9] != 0 {
        return Err(HorizonError::Crypto("unsupported HENC flags".into()));
    }
    let chunk_size = u32::from_le_bytes(bytes[10..14].try_into().unwrap());
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(HorizonError::Crypto(format!(
            "invalid HENC chunk size: {chunk_size}"
        )));
    }
    let plaintext_len = u64::from_le_bytes(bytes[14..22].try_into().unwrap());
    let extra_len = u16::from_le_bytes(bytes[22..24].try_into().unwrap()) as usize;
    let total = FIXED_HEADER + extra_len + TAG_LEN;
    if extra_len < 16 + 1 || extra_len > 16 + MAX_KEY_ID_LEN || bytes.len() < total {
        return Err(HorizonError::Crypto("invalid HENC header length".into()));
    }
    let extra = &bytes[FIXED_HEADER..FIXED_HEADER + extra_len];
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&extra[..16]);
    let key_id = std::str::from_utf8(&extra[16..])
        .map_err(|_| HorizonError::Crypto("invalid HENC key id encoding".into()))?
        .to_string();
    Ok((
        HencHeader {
            chunk_size,
            plaintext_len,
            prefix,
            key_id,
            header_len: total,
        },
        extra_len,
        total,
    ))
}

/// Read just the plaintext size from a HENC header (used by VFS getattr / listing).
pub fn plain_size_from_path(path: impl AsRef<Path>) -> Result<u64> {
    Ok(read_header(path)?.plaintext_len)
}

pub fn is_henc_file(path: impl AsRef<Path>) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).is_ok() && &magic == MAGIC
}

pub fn read_header(path: impl AsRef<Path>) -> Result<HencHeader> {
    let path = path.as_ref();
    let mut f = File::open(path).ctx(path)?;
    let mut fixed = [0u8; FIXED_HEADER];
    f.read_exact(&mut fixed).ctx(path)?;
    // Parse fixed part manually to learn extra length.
    if &fixed[..8] != MAGIC || fixed[8] != VERSION {
        return Err(HorizonError::Crypto("not a HENC v1 file".into()));
    }
    let extra_len = u16::from_le_bytes(fixed[22..24].try_into().unwrap()) as usize;
    if !(17..=16 + MAX_KEY_ID_LEN).contains(&extra_len) {
        return Err(HorizonError::Crypto("invalid HENC header length".into()));
    }
    let mut rest = vec![0u8; extra_len + TAG_LEN];
    f.read_exact(&mut rest).ctx(path)?;
    let mut full = Vec::with_capacity(FIXED_HEADER + rest.len());
    full.extend_from_slice(&fixed);
    full.extend_from_slice(&rest);
    let (hdr, _, _) = parse_header(&full)?;
    Ok(hdr)
}

pub struct EncryptedFile {
    file: File,
    header: HencHeader,
    key: Key32,
}

impl EncryptedFile {
    pub fn create(path: impl AsRef<Path>, crypto: &StoreCrypto) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ctx(parent)?;
        }
        let mut prefix = [0u8; 16];
        OsRng.fill_bytes(&mut prefix);
        let key_id = crypto.key_id.as_bytes();
        if key_id.len() > MAX_KEY_ID_LEN {
            return Err(HorizonError::Crypto("key id too long".into()));
        }
        let header = HencHeader {
            chunk_size: DEFAULT_CHUNK_SIZE,
            plaintext_len: 0,
            prefix,
            key_id: crypto.key_id.clone(),
            header_len: FIXED_HEADER + 16 + key_id.len() + TAG_LEN,
        };
        let bytes = encode_header(&header, &crypto.key)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .ctx(path)?;
        file.write_all_at(&bytes, 0).ctx(path)?;
        Ok(Self {
            file,
            header,
            key: crypto.key.clone(),
        })
    }

    pub fn open(path: impl AsRef<Path>, crypto: &StoreCrypto) -> Result<Self> {
        let path = path.as_ref();
        let file = OpenOptions::new().read(true).write(true).open(path).ctx(path)?;
        let mut prefix_buf = [0u8; FIXED_HEADER];
        file.read_exact_at(&mut prefix_buf, 0).ctx(path)?;
        let extra_len = u16::from_le_bytes(prefix_buf[22..24].try_into().unwrap()) as usize;
        if !(17..=16 + MAX_KEY_ID_LEN).contains(&extra_len) {
            return Err(HorizonError::Crypto("invalid HENC header length".into()));
        }
        let total = FIXED_HEADER + extra_len + TAG_LEN;
        let mut full = vec![0u8; total];
        file.read_exact_at(&mut full, 0).ctx(path)?;
        let (header, _, _) = parse_header(&full)?;
        verify_header(&full, &header, &crypto.key)?;
        if header.key_id != crypto.key_id {
            return Err(HorizonError::Crypto(format!(
                "HENC key id mismatch: file uses {}, resolver provided {}",
                header.key_id, crypto.key_id
            )));
        }
        Ok(Self {
            file,
            header,
            key: crypto.key.clone(),
        })
    }

    /// Re-read and verify the header from the underlying file. Needed when
    /// another handle truncated/extended the same HENC file (e.g. FUSE SETATTR
    /// applied for O_TRUNC on an already-open handle).
    pub fn reload_header(&mut self) -> Result<()> {
        let mut prefix_buf = [0u8; FIXED_HEADER];
        self.file.read_exact_at(&mut prefix_buf, 0).ctx("<henc>")?;
        let extra_len = u16::from_le_bytes(prefix_buf[22..24].try_into().unwrap()) as usize;
        if !(17..=16 + MAX_KEY_ID_LEN).contains(&extra_len) {
            return Err(HorizonError::Crypto("invalid HENC header length".into()));
        }
        let total = FIXED_HEADER + extra_len + TAG_LEN;
        let mut full = vec![0u8; total];
        self.file.read_exact_at(&mut full, 0).ctx("<henc>")?;
        let (header, _, _) = parse_header(&full)?;
        verify_header(&full, &header, &self.key)?;
        if header.key_id != self.header.key_id {
            return Err(HorizonError::Crypto(format!(
                "HENC key id mismatch: file uses {}, handle expected {}",
                header.key_id, self.header.key_id
            )));
        }
        self.header = header;
        Ok(())
    }

    pub fn header(&self) -> &HencHeader {
        &self.header
    }

    pub fn plaintext_len(&self) -> u64 {
        self.header.plaintext_len
    }

    pub fn chunk_size(&self) -> u32 {
        self.header.chunk_size
    }

    fn physical_chunk_offset(&self, index: u64) -> u64 {
        self.header.header_len as u64
            + index * (self.header.chunk_size as u64 + TAG_LEN as u64)
    }

    fn chunk_count_for(len: u64, chunk_size: u32) -> u64 {
        len.div_ceil(chunk_size as u64)
    }

    fn read_chunk_plain(&self, index: u64) -> Result<Vec<u8>> {
        let cs = self.header.chunk_size as usize;
        let mut buf = vec![0u8; cs + TAG_LEN];
        let offset = self.physical_chunk_offset(index);
        let file_len = self.file.metadata().ctx("<henc>")?.len();
        let end = offset + (cs + TAG_LEN) as u64;
        if end > file_len {
            // Treat missing/partial chunks as zeros (freshly extended hole).
            return Ok(vec![0u8; cs]);
        }
        self.file.read_exact_at(&mut buf, offset).ctx("<henc>")?;
        // Sparse/unwritten chunks inside an extended file read as all-zero bytes;
        // a real AEAD chunk is never all-zero, so this safely represents holes.
        if buf.iter().all(|b| *b == 0) {
            return Ok(vec![0u8; cs]);
        }
        let aad = chunk_aad(&self.header.prefix, index, self.header.chunk_size);
        let nonce = chunk_nonce(&self.header.prefix, index);
        open(&self.key, &nonce, &aad, &buf)
            .map_err(|e| HorizonError::Integrity(format!("HENC chunk {index} authentication failed: {e}")))
    }

    fn write_chunk_plain(&self, index: u64, plain: &[u8]) -> Result<()> {
        if plain.len() != self.header.chunk_size as usize {
            return Err(HorizonError::Crypto("internal: invalid chunk length".into()));
        }
        let aad = chunk_aad(&self.header.prefix, index, self.header.chunk_size);
        let nonce = chunk_nonce(&self.header.prefix, index);
        let ct = seal(&self.key, &nonce, &aad, plain)?;
        let offset = self.physical_chunk_offset(index);
        self.file.write_all_at(&ct, offset).ctx("<henc>")?;
        Ok(())
    }

    /// Read up to `buf.len()` plaintext bytes starting at `offset`.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let len = self.header.plaintext_len;
        if offset >= len || buf.is_empty() {
            return Ok(0);
        }
        let to_read = (buf.len() as u64).min(len - offset) as usize;
        let cs = self.header.chunk_size as u64;
        let mut done = 0usize;
        while done < to_read {
            let cur = offset + done as u64;
            let index = cur / cs;
            let within = (cur % cs) as usize;
            let take = ((cs as usize) - within).min(to_read - done);
            let plain = self.read_chunk_plain(index)?;
            buf[done..done + take].copy_from_slice(&plain[within..within + take]);
            done += take;
        }
        Ok(to_read)
    }

    /// Read the entire plaintext into memory (used for small files and exports).
    pub fn read_all(&self) -> Result<Vec<u8>> {
        let len = self.header.plaintext_len as usize;
        let mut out = vec![0u8; len];
        let mut done = 0;
        while done < len {
            let n = self.read_at(done as u64, &mut out[done..])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        out.truncate(done);
        Ok(out)
    }

    /// Write all bytes at `offset`, extending the plaintext as needed.
    pub fn write_all_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let cs = self.header.chunk_size as usize;
        let old_len = self.header.plaintext_len;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| HorizonError::InvalidInput("HENC write offset overflow".into()))?;
        let existing_chunks = Self::chunk_count_for(old_len, self.header.chunk_size);
        let mut done = 0usize;
        while done < data.len() {
            let cur = offset + done as u64;
            let index = cur / cs as u64;
            let within = (cur % cs as u64) as usize;
            let take = (cs - within).min(data.len() - done);
            let mut plain = if index < existing_chunks {
                self.read_chunk_plain(index)?
            } else {
                vec![0u8; cs]
            };
            plain[within..within + take].copy_from_slice(&data[done..done + take]);
            self.write_chunk_plain(index, &plain)?;
            done += take;
        }
        if end > old_len {
            self.header.plaintext_len = end;
            self.rewrite_header()?;
        }
        Ok(())
    }

    pub fn set_len(&mut self, new_len: u64) -> Result<()> {
        let old_len = self.header.plaintext_len;
        let cs = self.header.chunk_size as usize;
        if new_len == old_len {
            return Ok(());
        }
        if new_len > old_len {
            self.header.plaintext_len = new_len;
            self.rewrite_header()?;
            return Ok(());
        }
        // Shrink: zero the tail of the new last chunk, then truncate physical file.
        if new_len % cs as u64 != 0 {
            let idx = new_len / cs as u64;
            let within = (new_len % cs as u64) as usize;
            let existing_chunks = Self::chunk_count_for(old_len, self.header.chunk_size);
            let mut plain = if idx < existing_chunks {
                self.read_chunk_plain(idx)?
            } else {
                vec![0u8; cs]
            };
            for b in plain[within..].iter_mut() {
                *b = 0;
            }
            self.write_chunk_plain(idx, &plain)?;
        }
        let new_chunks = Self::chunk_count_for(new_len, self.header.chunk_size);
        let phys_len = self.header.header_len as u64
            + new_chunks * (self.header.chunk_size as u64 + TAG_LEN as u64);
        self.header.plaintext_len = new_len;
        self.rewrite_header()?;
        self.file.set_len(phys_len).ctx("<henc>")?;
        Ok(())
    }

    pub fn sync_all(&self) -> Result<()> {
        self.file.sync_all().ctx("<henc>")?;
        Ok(())
    }

    fn rewrite_header(&self) -> Result<()> {
        let bytes = encode_header(&self.header, &self.key)?;
        if bytes.len() != self.header.header_len {
            return Err(HorizonError::Crypto("internal: header length changed".into()));
        }
        self.file.write_all_at(&bytes, 0).ctx("<henc>")?;
        Ok(())
    }
}

fn header_tag(key: &Key32, nonce: &[u8; 24], aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|e| HorizonError::Crypto(format!("cipher init failed: {e}")))?;
    // Detached encryption is used purely to compute the Poly1305 tag; the
    // encrypted scratch buffer is discarded and the header stays parseable.
    let mut scratch = data.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, &mut scratch)
        .map_err(|_| HorizonError::Crypto("header authentication tag failed".into()))?;
    Ok(tag.to_vec())
}

fn encode_header(header: &HencHeader, key: &Key32) -> Result<Vec<u8>> {
    let key_id = header.key_id.as_bytes();
    let extra_len = 16 + key_id.len();
    let mut out = Vec::with_capacity(FIXED_HEADER + extra_len + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(0);
    out.extend_from_slice(&header.chunk_size.to_le_bytes());
    out.extend_from_slice(&header.plaintext_len.to_le_bytes());
    out.extend_from_slice(&(extra_len as u16).to_le_bytes());
    out.extend_from_slice(&header.prefix);
    out.extend_from_slice(key_id);
    let nonce = header_nonce(&header.prefix);
    let tag = header_tag(key, &nonce, HEADER_AAD, &out)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

fn verify_header(full: &[u8], header: &HencHeader, key: &Key32) -> Result<()> {
    if full.len() < TAG_LEN {
        return Err(HorizonError::Integrity("HENC header truncated".into()));
    }
    let split = full.len() - TAG_LEN;
    let data = &full[..split];
    let tag = &full[split..];
    let nonce = header_nonce(&header.prefix);
    // The Poly1305 tag covers the keystream-masked header; header_tag derives
    // exactly that value from the stored plaintext header.
    let expected = header_tag(key, &nonce, HEADER_AAD, data)?;
    let diff = expected
        .iter()
        .zip(tag.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if expected.len() == tag.len() && diff == 0 {
        Ok(())
    } else {
        Err(HorizonError::Integrity(
            "HENC header authentication failed (wrong key or tampered header)".into(),
        ))
    }
}

/// Small convenience helpers for whole-file encryption.
pub fn encrypt_bytes(data: &[u8], crypto: &StoreCrypto, path: &Path) -> Result<()> {
    let mut f = EncryptedFile::create(path, crypto)?;
    f.write_all_at(0, data)?;
    f.sync_all()
}

pub fn decrypt_file(path: &Path, crypto: &StoreCrypto) -> Result<Vec<u8>> {
    EncryptedFile::open(path, crypto)?.read_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_tag_roundtrip_internal() {
        let key = Key32::generate();
        let h = HencHeader {
            chunk_size: DEFAULT_CHUNK_SIZE,
            plaintext_len: 0,
            prefix: [7u8; 16],
            key_id: "store:abc:v1".into(),
            header_len: 24 + 16 + 12 + 16,
        };
        let enc = encode_header(&h, &key).unwrap();
        println!("enc len {} hdr_len {}", enc.len(), h.header_len);
        let (parsed, _, _) = parse_header(&enc).unwrap();
        verify_header(&enc, &parsed, &key).unwrap();
        // Tampering with the stored plaintext length must fail authentication.
        let mut tampered = enc.clone();
        tampered[14] ^= 0x01;
        assert!(verify_header(&tampered, &parsed, &key).is_err());
        let other = Key32::generate();
        assert!(verify_header(&enc, &parsed, &other).is_err());
    }
}
