use crate::{CryptoError, CryptoResult};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

pub const TOTP_PERIOD_SECS: u64 = 30;
pub const TOTP_DIGITS: u32 = 6;

/// Generates a random 20-byte Base32-encoded TOTP secret.
pub fn generate_totp_secret() -> String {
    let mut secret = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    BASE32_NOPAD.encode(&secret)
}

/// Builds a standard `otpauth://totp/...` URI for authenticator apps.
pub fn build_otpauth_uri(issuer: &str, account: &str, secret_base32: &str) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret_base32}&issuer={issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    )
}

/// Computes the 6-digit RFC 6238 TOTP code at the given Unix timestamp.
pub fn compute_totp_at(secret_base32: &str, unix_secs: u64) -> CryptoResult<String> {
    let normalized = secret_base32.trim().to_ascii_uppercase().replace('=', "");
    let key = BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|e| CryptoError::Totp(format!("invalid base32 secret: {e}")))?;
    let counter = unix_secs / TOTP_PERIOD_SECS;
    let mut mac = HmacSha1::new_from_slice(&key)
        .map_err(|e| CryptoError::Totp(e.to_string()))?;
    mac.update(&counter.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let offset = (result[19] & 0x0f) as usize;
    let code_int = (((result[offset] as u32) & 0x7f) << 24)
        | ((result[offset + 1] as u32) << 16)
        | ((result[offset + 2] as u32) << 8)
        | (result[offset + 3] as u32);
    let otp = code_int % 10u32.pow(TOTP_DIGITS);
    Ok(format!("{otp:06}"))
}

/// Verifies a 6-digit TOTP code allowing ±1 time step (30s) clock skew.
pub fn verify_totp_code(secret_base32: &str, code: &str, unix_secs: u64) -> CryptoResult<bool> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Ok(false);
    }
    for delta in [-1i64, 0, 1] {
        let ts = (unix_secs as i64 + delta * (TOTP_PERIOD_SECS as i64)).max(0) as u64;
        if compute_totp_at(secret_base32, ts)? == trimmed {
            return Ok(true);
        }
    }
    Ok(false)
}
