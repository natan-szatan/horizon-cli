use horizon_core::error::{HorizonError, IoContext, Result};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

pub fn sha1_hex(data: &[u8]) -> String {
    hex::encode(Sha1::digest(data))
}
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
pub fn sha512_hex(data: &[u8]) -> String {
    hex::encode(Sha512::digest(data))
}

fn hash_reader<R: Read, D: Digest>(mut reader: R) -> Result<String> {
    let mut hasher = D::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn sha1_file(path: impl AsRef<Path>) -> Result<String> {
    let path = path.as_ref();
    hash_reader::<_, Sha1>(File::open(path).ctx(path)?).map_err(|e| annotate(e, path))
}
pub fn sha256_file(path: impl AsRef<Path>) -> Result<String> {
    let path = path.as_ref();
    hash_reader::<_, Sha256>(File::open(path).ctx(path)?).map_err(|e| annotate(e, path))
}
pub fn sha512_file(path: impl AsRef<Path>) -> Result<String> {
    let path = path.as_ref();
    hash_reader::<_, Sha512>(File::open(path).ctx(path)?).map_err(|e| annotate(e, path))
}

fn annotate(_e: HorizonError, _path: &Path) -> HorizonError {
    HorizonError::Other("hash read failed".into())
}

/// Hash algorithms selectable from manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

pub fn hex_digest(algo: HashAlgorithm, data: &[u8]) -> String {
    match algo {
        HashAlgorithm::Sha1 => sha1_hex(data),
        HashAlgorithm::Sha256 => sha256_hex(data),
        HashAlgorithm::Sha512 => sha512_hex(data),
    }
}

pub fn verify_file_digest(path: impl AsRef<Path>, algo: HashAlgorithm, expected_hex: &str) -> Result<()> {
    let path = path.as_ref();
    let actual = match algo {
        HashAlgorithm::Sha1 => sha1_file(path)?,
        HashAlgorithm::Sha256 => sha256_file(path)?,
        HashAlgorithm::Sha512 => sha512_file(path)?,
    };
    if actual.eq_ignore_ascii_case(expected_hex.trim()) {
        Ok(())
    } else {
        Err(HorizonError::Integrity(format!(
            "digest mismatch for {} ({algo:?}): expected {}, got {}",
            path.display(),
            expected_hex,
            actual
        )))
    }
}

pub fn copy_and_hash(src: &Path, dst: &Path) -> Result<String> {
    let mut input = File::open(src).ctx(src)?;
    let mut output = File::create(dst).ctx(dst)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = input.read(&mut buf).ctx(src)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        output.write_all(&buf[..n]).ctx(dst)?;
    }
    output.sync_all().ctx(dst)?;
    Ok(hex::encode(hasher.finalize()))
}
