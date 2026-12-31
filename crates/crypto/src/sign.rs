use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use horizon_core::error::{HorizonError, Result};
use rand_core::OsRng;

/// Ed25519 key pair used for license/update manifest signing and local integrity.
#[derive(Clone)]
pub struct Keypair {
    signing: SigningKey,
}

pub struct PublicKey {
    verifying: VerifyingKey,
}

impl Keypair {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        Self { signing }
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(bytes),
        }
    }

    pub fn from_secret_base64(s: &str) -> Result<Self> {
        let raw = B64
            .decode(s.trim())
            .map_err(|e| HorizonError::Crypto(format!("invalid base64 private key: {e}")))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| HorizonError::Crypto("invalid Ed25519 private key length".into()))?;
        Ok(Self::from_secret_bytes(&arr))
    }

    pub fn secret_base64(&self) -> String {
        B64.encode(self.signing.to_bytes())
    }

    pub fn public(&self) -> PublicKey {
        PublicKey {
            verifying: self.signing.verifying_key(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.signing.sign(message).to_bytes().to_vec()
    }

    pub fn sign_base64(&self, message: &[u8]) -> String {
        B64.encode(self.sign(message))
    }
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let verifying = VerifyingKey::from_bytes(bytes)
            .map_err(|e| HorizonError::Crypto(format!("invalid Ed25519 public key: {e}")))?;
        Ok(Self { verifying })
    }

    pub fn from_base64(s: &str) -> Result<Self> {
        let raw = B64
            .decode(s.trim())
            .map_err(|e| HorizonError::Crypto(format!("invalid base64 public key: {e}")))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| HorizonError::Crypto("invalid Ed25519 public key length".into()))?;
        Self::from_bytes(&arr)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let raw = hex::decode(s.trim())
            .map_err(|e| HorizonError::Crypto(format!("invalid hex public key: {e}")))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| HorizonError::Crypto("invalid Ed25519 public key length".into()))?;
        Self::from_bytes(&arr)
    }

    pub fn to_base64(&self) -> String {
        B64.encode(self.verifying.to_bytes())
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.verifying.to_bytes())
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let sig_bytes: [u8; 64] = signature
            .try_into()
            .map_err(|_| HorizonError::Crypto("invalid Ed25519 signature length".into()))?;
        let sig = Signature::from_bytes(&sig_bytes);
        self.verifying
            .verify(message, &sig)
            .map_err(|_| HorizonError::Crypto("invalid Ed25519 signature".into()))
    }

    pub fn verify_base64(&self, message: &[u8], signature_b64: &str) -> Result<()> {
        let raw = B64
            .decode(signature_b64.trim())
            .map_err(|e| HorizonError::Crypto(format!("invalid base64 signature: {e}")))?;
        self.verify(message, &raw)
    }
}

/// Parse a public key supplied either as base64, hex or with a `ed25519:` prefix.
pub fn parse_public_key(s: &str) -> Result<PublicKey> {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix("ed25519:") {
        return PublicKey::from_base64(rest);
    }
    if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        return PublicKey::from_hex(t);
    }
    PublicKey::from_base64(t)
}
