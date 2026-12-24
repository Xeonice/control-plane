use crate::authorization::{AgentLimitsSpec, MemoryScopeRights};
use crate::error::{DomainError, DomainResult};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningKeyStatus {
    Active,
    VerifyOnly,
    Retired,
}

impl SigningKeyStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::VerifyOnly => "verify_only",
            Self::Retired => "retired",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "active" => Ok(Self::Active),
            "verify_only" => Ok(Self::VerifyOnly),
            "retired" => Ok(Self::Retired),
            other => Err(DomainError::Validation(format!(
                "invalid signing key status: {other}"
            ))),
        }
    }
}

/// RFC 7517 Ed25519 Public JWK
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicJwk {
    pub kty: String, // "OKP"
    pub crv: String, // "Ed25519"
    pub alg: String, // "EdDSA"
    #[serde(rename = "use")]
    pub key_use: String, // "sig"
    pub kid: String,
    pub x: String, // base64url(32-byte public key)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<PublicJwk>,
}

/// BC-4 Aggregate Root #10: SigningKey (Ed25519 Key Ring)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningKey {
    pub kid: String,
    pub algorithm: String,
    pub public_jwk: PublicJwk,
    #[serde(skip_serializing)]
    pub private_key_enc: Vec<u8>,
    pub status: SigningKeyStatus,
    pub activated_at: DateTime<Utc>,
    pub retire_after: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

// ============================================================================
// Standard Control Plane Token Claims (4 Token Classes)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub aud: Vec<String>,
    pub typ: String, // "cp.access"
    pub jti: String,
    pub sub: String,
    pub username: String,
    pub display_name: String,
    pub actor_type: String,
    pub tenant_id: Option<String>,
    pub authz_epoch: i64,
    pub is_platform_admin: bool,
    pub tenant_perms: Vec<String>,
    pub project_perms: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub agent_limits: AgentLimitsSpec,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub project_agent_limits: BTreeMap<String, AgentLimitsSpec>,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxTokenClaims {
    pub iss: String,
    pub aud: String, // "agent-platform"
    pub typ: String, // "cp.sandbox"
    pub jti: String,
    pub sub: String, // Real owner principal_id (fixes legacy bug where sub was sandbox_id!)
    pub actor_type: String, // "agent_runtime"
    pub tenant_id: String,
    pub project_id: String,
    pub workspace_id: String,
    pub session_id: String,
    pub group_id: String,
    pub sandbox_id: String,
    pub authz_epoch: i64,
    pub allowed_projects: Vec<String>,
    pub perms: Vec<String>,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilebaseDlpClaim {
    pub allow_download: bool,
    pub allow_print: bool,
    pub allow_copy: bool,
    pub watermark: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilebaseCapabilityClaims {
    pub iss: String,
    pub aud: String, // "filebase"
    pub typ: String, // "cp.cap.filebase"
    pub jti: String,
    pub sub: String,
    pub actor_id: String,
    pub actor_display_name: String,
    pub actor_type: String,
    pub tenant_id: String,
    pub authz_epoch: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dsh_session_id: Option<String>,
    pub allowed_projects: Vec<String>,
    pub caps: Vec<String>,
    pub dlp: FilebaseDlpClaim,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryCapabilityClaims {
    pub iss: String,
    pub aud: String, // "mem0"
    pub typ: String, // "cp.cap.memory"
    pub jti: String,
    pub sub: String,
    pub actor_type: String,
    pub tenant_id: String,
    pub workspace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub authz_epoch: i64,
    pub scope_rights: MemoryScopeRights,
    pub admin_perms: Vec<String>,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxTokenBundle {
    pub sandbox_jwt: String,
    pub memory_token: String,
    pub filebase_token: String,
    pub bifrost_virtual_key: Option<String>,
    pub bifrost_mcp_virtual_key: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintSandboxBundleRequest {
    pub tenant_id: Uuid,
    pub project_id: Uuid,
    pub owner_principal_id: Uuid,
    pub session_id: String,
    pub sandbox_id: String,
    pub group_id: String,
    #[serde(default)]
    pub mounted_projects: Vec<Uuid>,
    pub ttl_seconds: Option<i64>,
}
