use crate::{CryptoError, CryptoResult};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString},
    Algorithm, Argon2, Params, Version,
};
use rand::rngs::OsRng;

/// Argon2id password hasher (m=19MiB..64MiB, t=3, p=1; fast-mode option for unit tests).
#[derive(Clone)]
pub struct PasswordHasher {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl Default for PasswordHasher {
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536, // 64 MiB per security spec
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl PasswordHasher {
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn engine(&self) -> CryptoResult<Argon2<'static>> {
        let params = Params::new(self.m_cost_kib, self.t_cost, self.p_cost, None)
            .map_err(|e| CryptoError::Password(e.to_string()))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    pub fn hash_password(&self, password: &str) -> CryptoResult<String> {
        if password.len() < 8 {
            return Err(CryptoError::Password(
                "password must be at least 8 characters".into(),
            ));
        }
        let salt = SaltString::generate(&mut OsRng);
        let hash = self
            .engine()?
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| CryptoError::Password(e.to_string()))?;
        Ok(hash.to_string())
    }

    pub fn verify_password(&self, password: &str, phc_hash: &str) -> CryptoResult<bool> {
        let parsed = PasswordHash::new(phc_hash)
            .map_err(|e| CryptoError::Password(e.to_string()))?;
        Ok(self
            .engine()?
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    }
}
