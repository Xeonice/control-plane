pub mod jws;
pub mod password;
pub mod redact;
pub mod totp;
pub mod vault;

use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("encryption error: {0}")]
    Encryption(String),
    #[error("decryption error: {0}")]
    Decryption(String),
    #[error("password hash error: {0}")]
    Password(String),
    #[error("jwt error: {0}")]
    Jwt(String),
    #[error("totp error: {0}")]
    Totp(String),
}

pub type CryptoResult<T> = Result<T, CryptoError>;

/// Generates an opaque cryptographically random token with a human-readable prefix (e.g. `cp_pat_...`).
pub fn generate_opaque_token(prefix: &str) -> (String, String, String) {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let body = hex::encode(bytes);
    let raw = format!("{prefix}{body}");
    let display_prefix = format!("{prefix}{}", &body[..8]);
    let hash = sha256_hex(&raw);
    (raw, display_prefix, hash)
}

pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

/// Generates a 16-character bootstrap passcode excluding visually ambiguous characters (0, O, l, 1, I).
pub fn generate_bootstrap_password() -> String {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}
