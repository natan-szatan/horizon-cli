use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use horizon_core::error::{HorizonError, Result};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 256-bit symmetric key.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Key32(pub [u8; 32]);

impl Key32 {
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self(key)
    }
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(HorizonError::Crypto(format!(
                "expected 32-byte key, got {} bytes",
                bytes.len()
            )));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for Key32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

pub fn random_nonce() -> [u8; 24] {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

/// XChaCha20-Poly1305 encrypt. Returns ciphertext with a 16-byte Poly1305 tag appended.
pub fn seal(key: &Key32, nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|e| HorizonError::Crypto(format!("cipher init failed: {e}")))?;
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    out.extend_from_slice(plaintext);
    cipher
        .encrypt_in_place(XNonce::from_slice(nonce), aad, &mut out)
        .map_err(|_| HorizonError::Crypto("encryption failed".into()))?;
    Ok(out)
}

/// XChaCha20-Poly1305 decrypt. `ciphertext` must include the 16-byte tag.
pub fn open(key: &Key32, nonce: &[u8; 24], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() < 16 {
        return Err(HorizonError::Crypto("ciphertext too short".into()));
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|e| HorizonError::Crypto(format!("cipher init failed: {e}")))?;
    let mut buf = ciphertext.to_vec();
    cipher
        .decrypt_in_place(XNonce::from_slice(nonce), aad, &mut buf)
        .map_err(|_| HorizonError::Crypto("authentication failed (wrong key or tampered data)".into()))?;
    Ok(buf)
}

/// Convenience wrapper with the 16-byte tag prepended to the ciphertext.
pub fn seal_prefixed(key: &Key32, nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let body = seal(key, nonce, aad, plaintext)?;
    let mut out = Vec::with_capacity(24 + body.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn open_prefixed(key: &Key32, aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 24 + 16 {
        return Err(HorizonError::Crypto("prefixed ciphertext too short".into()));
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&data[..24]);
    open(key, &nonce, aad, &data[24..])
}
