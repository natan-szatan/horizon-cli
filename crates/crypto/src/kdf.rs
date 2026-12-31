use crate::aead::Key32;
use argon2::{Algorithm, Argon2, Params, Version};
use horizon_core::error::{HorizonError, Result};
use serde::{Deserialize, Serialize};

/// Argon2id parameters stored alongside password-protected data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        // 64 MiB, 3 iterations, 1 lane - interactive login / log export strength.
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Argon2Params {
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 4 * 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Derive a 256-bit key from a password with Argon2id.
pub fn derive_key(password: &[u8], salt: &[u8], params: &Argon2Params) -> Result<Key32> {
    if salt.len() < 8 {
        return Err(HorizonError::Crypto("Argon2 salt must be at least 8 bytes".into()));
    }
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| HorizonError::Crypto(format!("invalid Argon2 parameters: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| HorizonError::Crypto(format!("Argon2id key derivation failed: {e}")))?;
    Ok(Key32(out))
}
