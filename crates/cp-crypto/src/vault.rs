use crate::{CryptoError, CryptoResult};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

const ENVELOPE_VERSION: u8 = 0x01;
const NONCE_LEN: usize = 12;

/// AES-256-GCM envelope vault backed by `CP_MASTER_KEK`.
/// Wire format: `[version(1B) || nonce(12B) || ciphertext+tag]`.
#[derive(Clone)]
pub struct MasterKeyVault {
    key_bytes: [u8; 32],
}

impl MasterKeyVault {
    /// Accepts 32-byte base64, 64-char hex, or arbitrary passphrase (derived via SHA-256 in dev).
    pub fn from_kek_str(raw: &str) -> CryptoResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CryptoError::Encryption("CP_MASTER_KEK cannot be empty".into()));
        }
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
            if decoded.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&decoded);
                return Ok(Self { key_bytes: key });
            }
        }
        if let Ok(decoded) = hex::decode(trimmed) {
            if decoded.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&decoded);
                return Ok(Self { key_bytes: key });
            }
        }
        let digest = Sha256::digest(trimmed.as_bytes());
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        Ok(Self { key_bytes: key })
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        let cipher = Aes256Gcm::new_from_slice(&self.key_bytes)
            .map_err(|e| CryptoError::Encryption(e.to_string()))?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|e| CryptoError::Encryption(e.to_string()))?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
        out.push(ENVELOPE_VERSION);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt(&self, blob: &[u8]) -> CryptoResult<Vec<u8>> {
        if blob.len() < 1 + NONCE_LEN + 16 {
            return Err(CryptoError::Decryption("ciphertext too short".into()));
        }
        if blob[0] != ENVELOPE_VERSION {
            return Err(CryptoError::Decryption(format!(
                "unsupported envelope version: {}",
                blob[0]
            )));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key_bytes)
            .map_err(|e| CryptoError::Decryption(e.to_string()))?;
        let nonce = Nonce::from_slice(&blob[1..1 + NONCE_LEN]);
        cipher
            .decrypt(nonce, &blob[1 + NONCE_LEN..])
            .map_err(|e| CryptoError::Decryption(e.to_string()))
    }

    pub fn encrypt_str(&self, s: &str) -> CryptoResult<Vec<u8>> {
        self.encrypt(s.as_bytes())
    }

    pub fn decrypt_str(&self, blob: &[u8]) -> CryptoResult<String> {
        let bytes = self.decrypt(blob)?;
        String::from_utf8(bytes).map_err(|e| CryptoError::Decryption(e.to_string()))
    }
}
