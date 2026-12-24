use crate::error::{DomainError, DomainResult};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantStatus {
    Active,
    Suspended,
    Archived,
}

impl TenantStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Archived => "archived",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            "archived" => Ok(Self::Archived),
            other => Err(DomainError::Validation(format!(
                "invalid tenant status: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantQuotas {
    pub max_projects: u32,
    pub max_sandboxes: u32,
    pub monthly_budget_usd: f64,
}

impl Default for TenantQuotas {
    fn default() -> Self {
        Self {
            max_projects: 50,
            max_sandboxes: 20,
            monthly_budget_usd: 500.0,
        }
    }
}

impl TenantQuotas {
    pub fn validate(&self) -> DomainResult<()> {
        if self.monthly_budget_usd < 0.0 || !self.monthly_budget_usd.is_finite() {
            return Err(DomainError::Validation(
                "monthly_budget_usd must be non-negative finite".into(),
            ));
        }
        Ok(())
    }
}

/// BC-2 Aggregate Root #5: Tenant (Organization / Company isolation boundary)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tenant {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub status: TenantStatus,
    pub default_policy_id: Option<Uuid>,
    pub quotas: TenantQuotas,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Tenant {
    pub fn new(
        slug: impl Into<String>,
        name: impl Into<String>,
        quotas: TenantQuotas,
        created_by: Option<Uuid>,
    ) -> DomainResult<Self> {
        let slug = validate_slug(&slug.into())?;
        let name = name.into().trim().to_string();
        if name.is_empty() {
            return Err(DomainError::Validation("tenant name cannot be empty".into()));
        }
        quotas.validate()?;
        let now = Utc::now();
        Ok(Self {
            id: Uuid::new_v4(),
            slug,
            name,
            status: TenantStatus::Active,
            default_policy_id: None,
            quotas,
            created_by,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn ensure_active(&self) -> DomainResult<()> {
        if self.status != TenantStatus::Active {
            return Err(DomainError::forbidden(
                format!("tenant '{}' is {}", self.slug, self.status.as_str()),
                None,
            ));
        }
        Ok(())
    }

    pub fn suspend(&mut self) {
        self.status = TenantStatus::Suspended;
        self.updated_at = Utc::now();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectStatus {
    Active,
    Archived,
}

impl ProjectStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "active" => Ok(Self::Active),
            "archived" => Ok(Self::Archived),
            other => Err(DomainError::Validation(format!(
                "invalid project status: {other}"
            ))),
        }
    }
}

/// BC-2 Aggregate Root #6: Project / Workspace SSOT (unified UUID across all 4 services)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub status: ProjectStatus,
    pub default_policy_id: Option<Uuid>,
    pub enabled_services: Vec<String>,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Project {
    pub fn new(
        tenant_id: Uuid,
        slug: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        enabled_services: Option<Vec<String>>,
        default_policy_id: Option<Uuid>,
        created_by: Option<Uuid>,
    ) -> DomainResult<Self> {
        let slug = validate_slug(&slug.into())?;
        let name = name.into().trim().to_string();
        if name.is_empty() {
            return Err(DomainError::Validation("project name cannot be empty".into()));
        }
        let services = enabled_services.unwrap_or_else(|| {
            vec![
                "agent-platform".into(),
                "filebase".into(),
                "mem0".into(),
                "bifrost".into(),
            ]
        });
        let now = Utc::now();
        Ok(Self {
            id: Uuid::new_v4(),
            tenant_id,
            slug,
            name,
            description: description.into(),
            status: ProjectStatus::Active,
            default_policy_id,
            enabled_services: services,
            created_by,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn archive(&mut self) {
        self.status = ProjectStatus::Archived;
        self.updated_at = Utc::now();
    }
}

pub fn validate_slug(raw: &str) -> DomainResult<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.len() < 2 || s.len() > 64 {
        return Err(DomainError::Validation("slug must be 2..=64 chars".into()));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(DomainError::Validation(
            "slug may only contain [a-z0-9_-]".into(),
        ));
    }
    Ok(s)
}
