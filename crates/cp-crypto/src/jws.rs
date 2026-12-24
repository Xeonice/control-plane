use crate::{CryptoError, CryptoResult};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey as DalekSigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwsHeader {
    pub alg: String,
    pub typ: String,
    pub kid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ed25519PublicJwk {
    pub kty: String,
    pub crv: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub kid: String,
    pub x: String,
}

/// Pure RFC 8037 Ed25519 (EdDSA) JWT signer/verifier — 100% interoperable with
/// `jsonwebtoken`, TypeScript `jose`, PyJWT, and Go without PKCS#8 v1/v2 quirks.
#[derive(Clone)]
pub struct Ed25519Keypair {
    pub kid: String,
    secret_seed: [u8; 32],
}

impl Ed25519Keypair {
    pub fn generate(kid: impl Into<String>) -> Self {
        let sk = DalekSigningKey::generate(&mut OsRng);
        Self {
            kid: kid.into(),
            secret_seed: sk.to_bytes(),
        }
    }

    pub fn from_seed_bytes(kid: impl Into<String>, bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != 32 {
            return Err(CryptoError::Jwt("Ed25519 seed must be 32 bytes".into()));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(bytes);
        Ok(Self {
            kid: kid.into(),
            secret_seed: seed,
        })
    }

    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.secret_seed
    }

    pub fn public_jwk(&self) -> Ed25519PublicJwk {
        let sk = DalekSigningKey::from_bytes(&self.secret_seed);
        let vk = sk.verifying_key();
        Ed25519PublicJwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            alg: "EdDSA".into(),
            key_use: "sig".into(),
            kid: self.kid.clone(),
            x: URL_SAFE_NO_PAD.encode(vk.as_bytes()),
        }
    }

    pub fn sign_jwt<T: Serialize>(&self, claims: &T) -> CryptoResult<String> {
        let header = JwsHeader {
            alg: "EdDSA".into(),
            typ: "JWT".into(),
            kid: self.kid.clone(),
        };
        let header_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&header).map_err(|e| CryptoError::Jwt(e.to_string()))?,
        );
        let payload_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(claims).map_err(|e| CryptoError::Jwt(e.to_string()))?,
        );
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sk = DalekSigningKey::from_bytes(&self.secret_seed);
        let sig: Signature = sk.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        Ok(format!("{signing_input}.{sig_b64}"))
    }
}

pub fn decode_jwt_header(token: &str) -> CryptoResult<JwsHeader> {
    let mut parts = token.split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| CryptoError::Jwt("malformed jwt".into()))?;
    let raw = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| CryptoError::Jwt(format!("invalid header base64: {e}")))?;
    serde_json::from_slice(&raw).map_err(|e| CryptoError::Jwt(format!("invalid header json: {e}")))
}

/// Verifies an EdDSA JWT against a set of public JWKs, checking signature, `alg == "EdDSA"`, and `exp`.
pub fn verify_jwt_with_jwks<T: DeserializeOwned>(
    token: &str,
    jwks: &[Ed25519PublicJwk],
    expected_iss: Option<&str>,
) -> CryptoResult<(JwsHeader, T)> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(CryptoError::Jwt("jwt must have 3 dot-separated segments".into()));
    }
    let header = decode_jwt_header(token)?;
    if header.alg != "EdDSA" {
        return Err(CryptoError::Jwt(format!(
            "unsupported alg '{}', expected EdDSA",
            header.alg
        )));
    }
    let jwk = jwks
        .iter()
        .find(|k| k.kid == header.kid && k.kty == "OKP" && k.crv == "Ed25519")
        .ok_or_else(|| CryptoError::Jwt(format!("unknown signing kid '{}'", header.kid)))?;

    let pub_bytes = URL_SAFE_NO_PAD
        .decode(&jwk.x)
        .map_err(|e| CryptoError::Jwt(format!("invalid jwk x: {e}")))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| CryptoError::Jwt("ed25519 public key must be 32 bytes".into()))?;
    let vk = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| CryptoError::Jwt(format!("invalid ed25519 public key: {e}")))?;

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| CryptoError::Jwt(format!("invalid sig base64: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CryptoError::Jwt("ed25519 signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_arr);

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    vk.verify(signing_input.as_bytes(), &sig)
        .map_err(|_| CryptoError::Jwt("signature verification failed".into()))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| CryptoError::Jwt(format!("invalid payload base64: {e}")))?;
    let raw_val: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| CryptoError::Jwt(format!("invalid payload json: {e}")))?;

    let now = Utc::now().timestamp();
    if let Some(exp) = raw_val.get("exp").and_then(|v| v.as_i64()) {
        if exp <= now {
            return Err(CryptoError::Jwt("token expired".into()));
        }
    } else {
        return Err(CryptoError::Jwt("token missing exp claim".into()));
    }
    if let Some(iss_req) = expected_iss {
        if raw_val.get("iss").and_then(|v| v.as_str()) != Some(iss_req) {
            return Err(CryptoError::Jwt("issuer mismatch".into()));
        }
    }

    let claims: T = serde_json::from_value(raw_val)
        .map_err(|e| CryptoError::Jwt(format!("claims deserialize error: {e}")))?;
    Ok((header, claims))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::password::PasswordHasher;
    use crate::redact::redact_sensitive_json;
    use crate::totp::{compute_totp_at, generate_totp_secret, verify_totp_code};
    use crate::vault::MasterKeyVault;
    use jsonwebtoken::{Algorithm, DecodingKey, Validation};

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct SampleClaims {
        iss: String,
        sub: String,
        exp: i64,
    }

    #[test]
    fn ed25519_jwt_roundtrip_and_jsonwebtoken_interop() {
        let kp = Ed25519Keypair::generate("cp-ed25519-test-1");
        let jwk = kp.public_jwk();
        let claims = SampleClaims {
            iss: "control-plane".into(),
            sub: "u_zhangsan".into(),
            exp: Utc::now().timestamp() + 300,
        };
        let token = kp.sign_jwt(&claims).unwrap();

        // 1. Verify using cp-crypto verifier
        let (hdr, decoded) =
            verify_jwt_with_jwks::<SampleClaims>(&token, &[jwk.clone()], Some("control-plane"))
                .unwrap();
        assert_eq!(hdr.kid, "cp-ed25519-test-1");
        assert_eq!(decoded, claims);

        // 2. Cross-verify using external `jsonwebtoken` crate DecodingKey::from_ed_components!
        let dk = DecodingKey::from_ed_components(&jwk.x).unwrap();
        let mut val = Validation::new(Algorithm::EdDSA);
        val.set_issuer(&["control-plane"]);
        let td = jsonwebtoken::decode::<SampleClaims>(&token, &dk, &val).unwrap();
        assert_eq!(td.claims, claims);
    }

    #[test]
    fn aes_gcm_vault_and_argon2_and_totp_and_redactor() {
        let vault = MasterKeyVault::from_kek_str("test-master-kek-32-bytes-minimum").unwrap();
        let ct = vault.encrypt_str("sk-bf-super-secret-vk").unwrap();
        assert_eq!(vault.decrypt_str(&ct).unwrap(), "sk-bf-super-secret-vk");

        let hasher = PasswordHasher::fast_for_tests();
        let hash = hasher.hash_password("StrongPass123!").unwrap();
        assert!(hasher.verify_password("StrongPass123!", &hash).unwrap());
        assert!(!hasher.verify_password("WrongPass!", &hash).unwrap());

        let secret = generate_totp_secret();
        let now = 1766372400u64;
        let code = compute_totp_at(&secret, now).unwrap();
        assert!(verify_totp_code(&secret, &code, now).unwrap());
        assert!(verify_totp_code(&secret, &code, now + 29).unwrap());
        assert!(!verify_totp_code(&secret, "000000", now + 120).unwrap());

        let dirty = serde_json::json!({
            "username": "zhangsan",
            "password": "plain-password",
            "nested": { "api_key": "sk-123", "bifrost_vk_value": "vk-999", "safe": "ok" }
        });
        let clean = redact_sensitive_json(&dirty);
        assert_eq!(clean["username"], "zhangsan");
        assert_eq!(clean["password"], "[REDACTED]");
        assert_eq!(clean["nested"]["api_key"], "[REDACTED]");
        assert_eq!(clean["nested"]["bifrost_vk_value"], "[REDACTED]");
        assert_eq!(clean["nested"]["safe"], "ok");
    }
}
