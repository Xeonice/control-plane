use crate::error::{DomainError, DomainResult};
use crate::identity::Principal;
use crate::organization::Tenant;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

// ============================================================================
// Canonical 5-Domain Permission Catalog
// ============================================================================

pub const PLATFORM_ONLY_PERMISSIONS: &[&str] = &[
    "cp.tenant:read",
    "cp.tenant:manage",
    "cp.idp:read",
    "cp.idp:manage",
    "bifrost.provider:read",
    "bifrost.provider:manage",
    "bifrost.mcp_server:read",
    "bifrost.mcp_server:manage",
    "bifrost.routing:manage",
];

pub const ALL_PERMISSIONS: &[(&str, &str, &str, &str)] = &[
    // (code, domain, risk, zh_label)
    ("cp.tenant:read", "cp", "L0", "查看租户列表与详情"),
    ("cp.tenant:manage", "cp", "L2", "创建、冻结或归档租户"),
    ("cp.idp:read", "cp", "L0", "查看企业 SSO 身份源配置"),
    ("cp.idp:manage", "cp", "L2", "配置 OIDC/OAuth2/LDAP 登录源"),
    ("cp.user:read", "cp", "L0", "查看用户与服务账号"),
    ("cp.user:manage", "cp", "L2", "创建、编辑、重置 MFA 与冻结账号"),
    ("cp.role:read", "cp", "L0", "查看角色与策略模板"),
    ("cp.role:manage", "cp", "L1", "新增或修改自定义角色与策略模板"),
    ("cp.binding:manage", "cp", "L1", "分配/撤销角色绑定与显式 Deny"),
    ("cp.project:read", "cp", "L0", "查看项目空间与服务状态"),
    ("cp.project:manage", "cp", "L1", "创建、修改与归档项目空间"),
    ("cp.token:manage_self", "cp", "L1", "管理个人 PAT 访问令牌"),
    ("cp.token:revoke_any", "cp", "L2", "强制吊销他人令牌与登录会话"),
    ("cp.audit:read", "cp", "L0", "查看统一审计日志与变更 Diff"),
    ("cp.audit:export", "cp", "L1", "导出审计归档"),
    ("agent.session:read", "agent", "L0", "查看项目会话与事件流"),
    ("agent.session:write", "agent", "L1", "创建、唤醒、暂停沙箱与连入终端"),
    ("agent.session:delete", "agent", "L1", "删除会话与关联沙箱"),
    ("agent.workspace:read", "agent", "L0", "查看云端工作区列表"),
    ("agent.workspace:snapshot", "agent", "L1", "触发工作区快照持久化"),
    ("agent.profile:manage_self", "agent", "L1", "管理个人 DSH 去密配置"),
    ("agent.ops:read", "agent", "L0", "查看 L1-L3 运维大盘与调度状态"),
    ("filebase.artifact:read", "filebase", "L0", "列举目录树与分片读取派生文本"),
    ("filebase.artifact:preview", "filebase", "L0", "在线预览与音视频 Range 播放"),
    ("filebase.artifact:download", "filebase", "L1", "下载原文件（叠加 DLP 校验）"),
    ("filebase.artifact:upload", "filebase", "L1", "直传上传新文件与新版本"),
    ("filebase.artifact:wopi_write", "filebase", "L1", "Collabora Online 在线协同编辑"),
    ("filebase.artifact:agent_write", "filebase", "L1", "Agent 通过 MCP 归档交付产物"),
    ("filebase.artifact:delete", "filebase", "L1", "软删除/恢复项目文件"),
    ("filebase.dlp:manage", "filebase", "L2", "修改项目默认 DLP 防泄密策略"),
    ("memory.personal:rw", "memory", "L1", "读写删 personal 个人记忆"),
    ("memory.workspace:read", "memory", "L0", "检索浏览 workspace 项目记忆"),
    ("memory.workspace:write", "memory", "L1", "写入与清理 workspace 项目记忆"),
    ("memory.team:read", "memory", "L0", "检索浏览 team 团队公共记忆"),
    ("memory.team:propose", "memory", "L1", "提交团队公共记忆晋升提案"),
    ("memory.team:write", "memory", "L1", "直接写入或删除团队公共记忆"),
    ("memory.proposal:review", "memory", "L1", "审批通过或驳回团队记忆提案"),
    ("memory.seed:execute", "memory", "L1", "批量冷启动 Seed 导入模板/文档"),
    ("memory.ops:debug", "memory", "L0", "使用记忆检索精排调试台与健康页"),
    ("bifrost.inference:use", "bifrost", "L1", "使用隔离 Virtual Key 调用模型推理"),
    ("bifrost.mcp:use", "bifrost", "L1", "调用策略白名单内 MCP 工具"),
    ("bifrost.vk:read_self", "bifrost", "L0", "查看个人 CLI Virtual Key 用量"),
    ("bifrost.vk:rotate_self", "bifrost", "L1", "无感轮换个人 CLI Virtual Key"),
    ("bifrost.vk:manage", "bifrost", "L2", "管理、吊销与对账受控 Virtual Key"),
    ("bifrost.provider:read", "bifrost", "L0", "查看上游模型供应商清单"),
    ("bifrost.provider:manage", "bifrost", "L2", "增删改上游厂商与 API Key"),
    ("bifrost.mcp_server:read", "bifrost", "L0", "查看上游 MCP Server 注册列表"),
    ("bifrost.mcp_server:manage", "bifrost", "L2", "注册、修改与审核上游 MCP Server"),
    ("bifrost.routing:manage", "bifrost", "L2", "管理模型路由规则与定价覆写"),
    ("bifrost.logs:read", "bifrost", "L0", "查看网关调用日志与成本明细"),
];

pub fn is_valid_permission(code: &str) -> bool {
    ALL_PERMISSIONS.iter().any(|(c, _, _, _)| *c == code)
}

pub fn is_platform_only_permission(code: &str) -> bool {
    PLATFORM_ONLY_PERMISSIONS.contains(&code)
}

pub fn is_management_permission(code: &str) -> bool {
    code.starts_with("cp.")
        || matches!(
            code,
            "agent.ops:read"
                | "filebase.dlp:manage"
                | "memory.proposal:review"
                | "memory.team:write"
                | "memory.seed:execute"
                | "memory.ops:debug"
                | "bifrost.vk:manage"
                | "bifrost.provider:read"
                | "bifrost.provider:manage"
                | "bifrost.mcp_server:read"
                | "bifrost.mcp_server:manage"
                | "bifrost.routing:manage"
                | "bifrost.logs:read"
        )
}

// ============================================================================
// Scope Level & Type-Safe ScopeRef Enum
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeLevel {
    Platform,
    Tenant,
    Project,
}

impl ScopeLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Tenant => "tenant",
            Self::Project => "project",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "platform" => Ok(Self::Platform),
            "tenant" => Ok(Self::Tenant),
            "project" => Ok(Self::Project),
            other => Err(DomainError::Validation(format!(
                "invalid scope_level: {other}"
            ))),
        }
    }
}

/// Type-level guarantee of the 3-layer scope invariant (Platform | Tenant(tid) | Project(tid, pid)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "scope_type", rename_all = "snake_case")]
pub enum ScopeRef {
    Platform,
    Tenant { tenant_id: Uuid },
    Project { tenant_id: Uuid, project_id: Uuid },
}

impl ScopeRef {
    pub fn level(&self) -> ScopeLevel {
        match self {
            Self::Platform => ScopeLevel::Platform,
            Self::Tenant { .. } => ScopeLevel::Tenant,
            Self::Project { .. } => ScopeLevel::Project,
        }
    }

    pub fn tenant_id(&self) -> Option<Uuid> {
        match self {
            Self::Platform => None,
            Self::Tenant { tenant_id } | Self::Project { tenant_id, .. } => Some(*tenant_id),
        }
    }

    pub fn project_id(&self) -> Option<Uuid> {
        match self {
            Self::Project { project_id, .. } => Some(*project_id),
            _ => None,
        }
    }

    pub fn from_parts(
        scope_type: &str,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
    ) -> DomainResult<Self> {
        match (scope_type, tenant_id, project_id) {
            ("platform", None, None) => Ok(Self::Platform),
            ("tenant", Some(tid), None) => Ok(Self::Tenant { tenant_id: tid }),
            ("project", Some(tid), Some(pid)) => Ok(Self::Project {
                tenant_id: tid,
                project_id: pid,
            }),
            _ => Err(DomainError::InvariantViolation(
                "scope_type inconsistent with tenant_id/project_id".into(),
            )),
        }
    }
}

// ============================================================================
// PolicyProfile (Aggregate Root #8)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BifrostProviderAllowRule {
    pub provider: String,
    #[serde(default = "default_weight")]
    pub weight: f64,
    #[serde(default)]
    pub allowed_models: Vec<String>,
    #[serde(default)]
    pub blacklisted_models: Vec<String>,
    #[serde(default = "default_star_keys")]
    pub key_ids: Vec<String>,
}

fn default_weight() -> f64 {
    1.0
}
fn default_star_keys() -> Vec<String> {
    vec!["*".into()]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BifrostMcpAclRule {
    pub mcp_client_name: String,
    #[serde(default)]
    pub tools_to_execute: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BifrostBudgetSpec {
    pub max_limit_usd: f64,
    pub reset_duration: String, // e.g. "1M", "1d"
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BifrostRateLimitSpec {
    pub request_max_limit: Option<i64>,
    pub request_reset_duration: Option<String>,
    pub token_max_limit: Option<i64>,
    pub token_reset_duration: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct BifrostPolicySpec {
    #[serde(default)]
    pub allowed_providers: Vec<BifrostProviderAllowRule>,
    #[serde(default)]
    pub mcp_acl: Vec<BifrostMcpAclRule>,
    #[serde(default)]
    pub budget: Option<BifrostBudgetSpec>,
    #[serde(default)]
    pub rate_limit: Option<BifrostRateLimitSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FilebaseDlpPolicy {
    pub allow_download: bool,
    pub allow_print: bool,
    pub allow_copy: bool,
    pub watermark_template: String,
}

impl Default for FilebaseDlpPolicy {
    fn default() -> Self {
        Self {
            allow_download: true,
            allow_print: false,
            allow_copy: false,
            watermark_template: "{{display_name}} | {{date}}".into(),
        }
    }
}

impl FilebaseDlpPolicy {
    /// Security invariant: merging two DLP policies always keeps the STRICTEST restriction.
    pub fn merge_strictest(&self, other: &Self) -> Self {
        Self {
            allow_download: self.allow_download && other.allow_download,
            allow_print: self.allow_print && other.allow_print,
            allow_copy: self.allow_copy && other.allow_copy,
            watermark_template: if !other.watermark_template.trim().is_empty() {
                other.watermark_template.clone()
            } else {
                self.watermark_template.clone()
            },
        }
    }

    pub fn render_watermark(&self, display_name: &str, email: Option<&str>, date: &str) -> String {
        self.watermark_template
            .replace("{{display_name}}", display_name)
            .replace("{{email}}", email.unwrap_or(""))
            .replace("{{date}}", date)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentLimitsSpec {
    pub max_concurrent_sandboxes: u32,
    pub allowed_scheduling_policies: Vec<String>,
}

impl Default for AgentLimitsSpec {
    fn default() -> Self {
        Self {
            max_concurrent_sandboxes: 3,
            allowed_scheduling_policies: vec!["busy_fork".into(), "reuse_workspace".into()],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PolicySpec {
    #[serde(default)]
    pub bifrost: BifrostPolicySpec,
    #[serde(default)]
    pub filebase_dlp: FilebaseDlpPolicy,
    #[serde(default)]
    pub agent_limits: AgentLimitsSpec,
}

impl PolicySpec {
    pub fn validate(&self) -> DomainResult<()> {
        if let Some(b) = &self.bifrost.budget {
            if b.max_limit_usd < 0.0 || !b.max_limit_usd.is_finite() {
                return Err(DomainError::Validation(
                    "budget.max_limit_usd must be non-negative".into(),
                ));
            }
        }
        if let Some(rl) = &self.bifrost.rate_limit {
            if let Some(r) = rl.request_max_limit {
                if r < 0 {
                    return Err(DomainError::Validation(
                        "rate_limit.request_max_limit must be >= 0".into(),
                    ));
                }
            }
            if let Some(t) = rl.token_max_limit {
                if t < 0 {
                    return Err(DomainError::Validation(
                        "rate_limit.token_max_limit must be >= 0".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Deterministic SHA-256 hash over normalized policy spec (eliminates false Bifrost drift).
    pub fn canonical_hash(&self) -> String {
        let mut normalized = self.clone();
        normalized
            .bifrost
            .allowed_providers
            .sort_by(|a, b| a.provider.cmp(&b.provider));
        for p in &mut normalized.bifrost.allowed_providers {
            p.allowed_models.sort();
            p.blacklisted_models.sort();
            p.key_ids.sort();
        }
        normalized
            .bifrost
            .mcp_acl
            .sort_by(|a, b| a.mcp_client_name.cmp(&b.mcp_client_name));
        for m in &mut normalized.bifrost.mcp_acl {
            m.tools_to_execute.sort();
        }
        normalized.agent_limits.allowed_scheduling_policies.sort();
        let bytes = serde_json::to_vec(&normalized).unwrap_or_default();
        hex::encode(Sha256::digest(bytes))
    }
}

/// BC-3 Aggregate Root #8: PolicyProfile
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyProfile {
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub name: String,
    pub description: String,
    pub spec: PolicySpec,
    pub version: i32,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl PolicyProfile {
    pub fn new(
        tenant_id: Option<Uuid>,
        name: impl Into<String>,
        description: impl Into<String>,
        spec: PolicySpec,
        created_by: Option<Uuid>,
    ) -> DomainResult<Self> {
        let name = name.into().trim().to_string();
        if name.is_empty() {
            return Err(DomainError::Validation(
                "policy profile name cannot be empty".into(),
            ));
        }
        spec.validate()?;
        let now = Utc::now();
        Ok(Self {
            id: Uuid::new_v4(),
            tenant_id,
            name,
            description: description.into(),
            spec,
            version: 1,
            created_by,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn update_spec(&mut self, spec: PolicySpec) -> DomainResult<String> {
        spec.validate()?;
        self.spec = spec;
        self.version += 1;
        self.updated_at = Utc::now();
        Ok(self.spec.canonical_hash())
    }
}

// ============================================================================
// Role (Aggregate Root #7) & Built-in 7 System Roles
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Role {
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub scope_level: ScopeLevel,
    pub is_system: bool,
    pub permissions: Vec<String>,
    pub default_policy_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Role {
    pub fn new_custom(
        tenant_id: Option<Uuid>,
        slug: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        scope_level: ScopeLevel,
        permissions: Vec<String>,
        default_policy_id: Option<Uuid>,
    ) -> DomainResult<Self> {
        let slug = crate::organization::validate_slug(&slug.into())?;
        validate_role_permissions(tenant_id.is_some(), scope_level, &permissions)?;
        let now = Utc::now();
        Ok(Self {
            id: Uuid::new_v4(),
            tenant_id,
            slug,
            name: name.into(),
            description: description.into(),
            scope_level,
            is_system: false,
            permissions: dedup_sorted(permissions),
            default_policy_id,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn update_permissions(&mut self, permissions: Vec<String>) -> DomainResult<()> {
        validate_role_permissions(self.tenant_id.is_some(), self.scope_level, &permissions)?;
        self.permissions = dedup_sorted(permissions);
        self.updated_at = Utc::now();
        Ok(())
    }

    pub fn ensure_deletable(&self) -> DomainResult<()> {
        if self.is_system {
            return Err(DomainError::InvariantViolation(format!(
                "built-in system role '{}' cannot be deleted",
                self.slug
            )));
        }
        Ok(())
    }
}

fn validate_role_permissions(
    is_tenant_custom: bool,
    scope_level: ScopeLevel,
    permissions: &[String],
) -> DomainResult<()> {
    for p in permissions {
        if !is_valid_permission(p) {
            return Err(DomainError::Validation(format!(
                "unknown permission code: '{p}'"
            )));
        }
        if (is_tenant_custom || scope_level != ScopeLevel::Platform)
            && is_platform_only_permission(p)
        {
            return Err(DomainError::InvariantViolation(format!(
                "tenant/project role cannot include platform-only permission '{p}'"
            )));
        }
    }
    Ok(())
}

fn dedup_sorted(v: Vec<String>) -> Vec<String> {
    let set: BTreeSet<String> = v.into_iter().collect();
    set.into_iter().collect()
}

pub fn builtin_system_roles() -> Vec<Role> {
    let now = Utc::now();
    let all_codes: Vec<String> = ALL_PERMISSIONS
        .iter()
        .map(|(c, _, _, _)| (*c).to_string())
        .collect();

    let mk = |slug: &str, name: &str, desc: &str, scope: ScopeLevel, perms: Vec<&str>| Role {
        id: Uuid::new_v4(),
        tenant_id: None,
        slug: slug.into(),
        name: name.into(),
        description: desc.into(),
        scope_level: scope,
        is_system: true,
        permissions: dedup_sorted(perms.into_iter().map(str::to_string).collect()),
        default_policy_id: None,
        created_at: now,
        updated_at: now,
    };

    vec![
        Role {
            id: Uuid::new_v4(),
            tenant_id: None,
            slug: "platform_super_admin".into(),
            name: "平台超级管理员".into(),
            description: "系统最高负责人：租户生命周期、SSO、Bifrost 全局厂商/MCP 与审计".into(),
            scope_level: ScopeLevel::Platform,
            is_system: true,
            permissions: all_codes,
            default_policy_id: None,
            created_at: now,
            updated_at: now,
        },
        mk(
            "platform_auditor",
            "平台全局审计员",
            "跨租户只读审计与合规巡检，零写权限",
            ScopeLevel::Platform,
            vec![
                "cp.tenant:read",
                "cp.idp:read",
                "cp.user:read",
                "cp.role:read",
                "cp.project:read",
                "cp.audit:read",
                "cp.audit:export",
                "agent.session:read",
                "agent.workspace:read",
                "agent.ops:read",
                "filebase.artifact:read",
                "filebase.artifact:preview",
                "memory.workspace:read",
                "memory.team:read",
                "memory.ops:debug",
                "bifrost.provider:read",
                "bifrost.mcp_server:read",
                "bifrost.logs:read",
            ],
        ),
        mk(
            "tenant_admin",
            "租户管理员",
            "租户级 IT 负责人：管理本公司成员、自定义角色、项目、预算与团队记忆提案审批",
            ScopeLevel::Tenant,
            vec![
                "cp.user:read",
                "cp.user:manage",
                "cp.role:read",
                "cp.role:manage",
                "cp.binding:manage",
                "cp.project:read",
                "cp.project:manage",
                "cp.token:manage_self",
                "cp.token:revoke_any",
                "cp.audit:read",
                "cp.audit:export",
                "agent.session:read",
                "agent.session:write",
                "agent.session:delete",
                "agent.workspace:read",
                "agent.workspace:snapshot",
                "agent.profile:manage_self",
                "agent.ops:read",
                "filebase.artifact:read",
                "filebase.artifact:preview",
                "filebase.artifact:download",
                "filebase.artifact:upload",
                "filebase.artifact:wopi_write",
                "filebase.artifact:agent_write",
                "filebase.artifact:delete",
                "filebase.dlp:manage",
                "memory.personal:rw",
                "memory.workspace:read",
                "memory.workspace:write",
                "memory.team:read",
                "memory.team:propose",
                "memory.team:write",
                "memory.proposal:review",
                "memory.seed:execute",
                "memory.ops:debug",
                "bifrost.inference:use",
                "bifrost.mcp:use",
                "bifrost.vk:read_self",
                "bifrost.vk:rotate_self",
                "bifrost.vk:manage",
                "bifrost.logs:read",
            ],
        ),
        mk(
            "tenant_auditor",
            "租户安全审计员",
            "租户级安全合规专员：只读查阅本租户审计、日志与记忆反污染",
            ScopeLevel::Tenant,
            vec![
                "cp.user:read",
                "cp.role:read",
                "cp.project:read",
                "cp.audit:read",
                "cp.audit:export",
                "agent.session:read",
                "agent.workspace:read",
                "filebase.artifact:read",
                "filebase.artifact:preview",
                "memory.workspace:read",
                "memory.team:read",
                "memory.ops:debug",
                "bifrost.logs:read",
            ],
        ),
        mk(
            "project_owner",
            "项目负责人",
            "项目空间组长：管理本项目成员、DLP、沙箱、资料、记忆 Seed 与团队提案",
            ScopeLevel::Project,
            vec![
                "cp.project:read",
                "cp.project:manage",
                "cp.binding:manage",
                "cp.token:manage_self",
                "agent.session:read",
                "agent.session:write",
                "agent.session:delete",
                "agent.workspace:read",
                "agent.workspace:snapshot",
                "agent.profile:manage_self",
                "filebase.artifact:read",
                "filebase.artifact:preview",
                "filebase.artifact:download",
                "filebase.artifact:upload",
                "filebase.artifact:wopi_write",
                "filebase.artifact:agent_write",
                "filebase.artifact:delete",
                "filebase.dlp:manage",
                "memory.personal:rw",
                "memory.workspace:read",
                "memory.workspace:write",
                "memory.team:read",
                "memory.team:propose",
                "memory.seed:execute",
                "memory.ops:debug",
                "bifrost.inference:use",
                "bifrost.mcp:use",
                "bifrost.vk:read_self",
                "bifrost.vk:rotate_self",
            ],
        ),
        mk(
            "project_member",
            "项目开发成员",
            "日常研发/业务成员：开沙箱、上传/协同改文档、读写项目记忆、按配额调模型与白名单 MCP",
            ScopeLevel::Project,
            vec![
                "cp.project:read",
                "cp.token:manage_self",
                "agent.session:read",
                "agent.session:write",
                "agent.workspace:read",
                "agent.workspace:snapshot",
                "agent.profile:manage_self",
                "filebase.artifact:read",
                "filebase.artifact:preview",
                "filebase.artifact:download",
                "filebase.artifact:upload",
                "filebase.artifact:wopi_write",
                "filebase.artifact:agent_write",
                "memory.personal:rw",
                "memory.workspace:read",
                "memory.workspace:write",
                "memory.team:read",
                "memory.team:propose",
                "bifrost.inference:use",
                "bifrost.mcp:use",
                "bifrost.vk:read_self",
                "bifrost.vk:rotate_self",
            ],
        ),
        mk(
            "project_viewer",
            "项目只读成员",
            "外部评审/只读访客：看会话历史、带水印在线预览、读记忆，零写零改",
            ScopeLevel::Project,
            vec![
                "cp.project:read",
                "agent.session:read",
                "agent.workspace:read",
                "filebase.artifact:read",
                "filebase.artifact:preview",
                "memory.workspace:read",
                "memory.team:read",
                "bifrost.inference:use",
            ],
        ),
    ]
}

// ============================================================================
// RoleBinding (Aggregate Root #9)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingEffect {
    Allow,
    Deny,
}

impl BindingEffect {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            other => Err(DomainError::Validation(format!(
                "invalid binding effect: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleBinding {
    pub id: Uuid,
    pub principal_id: Uuid,
    pub role_id: Uuid,
    pub scope: ScopeRef,
    pub effect: BindingEffect,
    pub policy_override_id: Option<Uuid>,
    pub source: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub granted_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

impl RoleBinding {
    pub fn new(
        principal_id: Uuid,
        role: &Role,
        scope: ScopeRef,
        effect: BindingEffect,
        policy_override_id: Option<Uuid>,
        source: impl Into<String>,
        expires_at: Option<DateTime<Utc>>,
        granted_by: Option<Uuid>,
    ) -> DomainResult<Self> {
        if role.scope_level != scope.level() {
            return Err(DomainError::InvariantViolation(format!(
                "role '{}' has scope_level '{}' which does not match binding scope '{}'",
                role.slug,
                role.scope_level.as_str(),
                scope.level().as_str()
            )));
        }
        Ok(Self {
            id: Uuid::new_v4(),
            principal_id,
            role_id: role.id,
            scope,
            effect,
            policy_override_id,
            source: source.into(),
            expires_at,
            granted_by,
            created_at: Utc::now(),
        })
    }

    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.map(|e| e > now).unwrap_or(true)
    }

    pub fn matches_context(&self, tenant_id: Option<Uuid>, project_id: Option<Uuid>) -> bool {
        match self.scope {
            ScopeRef::Platform => true,
            ScopeRef::Tenant { tenant_id: tid } => tenant_id == Some(tid),
            ScopeRef::Project {
                tenant_id: tid,
                project_id: pid,
            } => tenant_id == Some(tid) && project_id == Some(pid),
        }
    }
}

// ============================================================================
// Pure Domain Services: 5-Step AuthorizationEvaluator, AgentPrivilegeAttenuator,
// LastSuperAdminGuard
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainTraceItem {
    pub binding_id: Uuid,
    pub role_slug: String,
    pub scope: ScopeRef,
    pub effect: BindingEffect,
    pub permissions_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MemoryScopeRights {
    pub personal: Vec<String>,
    pub workspace: Vec<String>,
    pub team: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveAuthorization {
    pub principal_id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub is_platform_admin: bool,
    pub effective_permissions: BTreeSet<String>,
    pub denied_permissions: BTreeSet<String>,
    pub filebase_caps: Vec<String>,
    pub filebase_dlp: FilebaseDlpPolicy,
    pub memory_scopes: MemoryScopeRights,
    pub memory_admin_perms: Vec<String>,
    pub bifrost_policy: BifrostPolicySpec,
    pub agent_limits: AgentLimitsSpec,
    pub explain_trace: Vec<ExplainTraceItem>,
}

pub struct AuthorizationEvaluator;

impl AuthorizationEvaluator {
    /// Pure 5-step RBAC evaluation (zero I/O, 100% deterministic):
    /// 1. Verify Principal and Tenant (if scoped) are Active.
    /// 2. Gather unexpired bindings matching Platform + Tenant + Project.
    /// 3. Allow union minus explicit Deny (Deny ALWAYS wins).
    /// 4. Merge Policies (DLP = strictest AND; Bifrost/Agent = highest specificity override).
    /// 5. Derive downstream Filebase 7-caps + Memory 3-scope rights + ExplainTrace.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        principal: &Principal,
        tenant: Option<&Tenant>,
        project_id: Option<Uuid>,
        project_default_policy: Option<&PolicyProfile>,
        bindings: &[RoleBinding],
        roles_by_id: &BTreeMap<Uuid, Role>,
        policies_by_id: &BTreeMap<Uuid, PolicyProfile>,
        now: DateTime<Utc>,
    ) -> DomainResult<EffectiveAuthorization> {
        // Step 1: Active status checks
        principal.ensure_active()?;
        if let Some(t) = tenant {
            t.ensure_active()?;
        }
        let tenant_id = tenant.map(|t| t.id);

        // Step 2 & 3: Collect unexpired matching bindings; Allow union minus Deny veto
        let mut allowed = BTreeSet::new();
        let mut denied = BTreeSet::new();
        let mut trace = Vec::new();
        let mut is_platform_admin = false;

        let mut merged_dlp = project_default_policy
            .map(|p| p.spec.filebase_dlp.clone())
            .unwrap_or_default();
        let mut bifrost_policy = project_default_policy
            .map(|p| p.spec.bifrost.clone())
            .unwrap_or_default();
        let mut agent_limits = project_default_policy
            .map(|p| p.spec.agent_limits.clone())
            .unwrap_or_default();
        let mut has_explicit_bifrost = project_default_policy.is_some();

        for b in bindings {
            if b.principal_id != principal.id || !b.is_active(now) {
                continue;
            }
            if !b.matches_context(tenant_id, project_id) {
                continue;
            }
            let Some(role) = roles_by_id.get(&b.role_id) else {
                continue;
            };
            if b.effect == BindingEffect::Allow
                && b.scope == ScopeRef::Platform
                && role.slug == "platform_super_admin"
            {
                is_platform_admin = true;
            }

            trace.push(ExplainTraceItem {
                binding_id: b.id,
                role_slug: role.slug.clone(),
                scope: b.scope,
                effect: b.effect,
                permissions_count: role.permissions.len(),
            });

            match b.effect {
                BindingEffect::Allow => {
                    for p in &role.permissions {
                        allowed.insert(p.clone());
                    }
                    // Apply role default policy then binding policy override
                    for pol_id in [role.default_policy_id, b.policy_override_id]
                        .into_iter()
                        .flatten()
                    {
                        if let Some(pol) = policies_by_id.get(&pol_id) {
                            merged_dlp = merged_dlp.merge_strictest(&pol.spec.filebase_dlp);
                            if !has_explicit_bifrost
                                || b.policy_override_id == Some(pol_id)
                                || !pol.spec.bifrost.allowed_providers.is_empty()
                            {
                                bifrost_policy = pol.spec.bifrost.clone();
                                has_explicit_bifrost = true;
                            }
                            agent_limits = pol.spec.agent_limits.clone();
                        }
                    }
                }
                BindingEffect::Deny => {
                    for p in &role.permissions {
                        denied.insert(p.clone());
                    }
                    if let Some(pol_id) = b.policy_override_id {
                        if let Some(pol) = policies_by_id.get(&pol_id) {
                            merged_dlp = merged_dlp.merge_strictest(&pol.spec.filebase_dlp);
                        }
                    }
                }
            }
        }

        // Deny strictly overrides Allow
        for d in &denied {
            allowed.remove(d);
        }

        // Step 5: Derive Filebase 7 atomic caps & Memory 3-scope rights
        let filebase_caps = derive_filebase_caps(&allowed, &merged_dlp);
        if !allowed.contains("filebase.artifact:download") {
            merged_dlp.allow_download = false;
        }
        let (memory_scopes, memory_admin_perms) = derive_memory_rights(&allowed);

        Ok(EffectiveAuthorization {
            principal_id: principal.id,
            tenant_id,
            project_id,
            is_platform_admin,
            effective_permissions: allowed,
            denied_permissions: denied,
            filebase_caps,
            filebase_dlp: merged_dlp,
            memory_scopes,
            memory_admin_perms,
            bifrost_policy,
            agent_limits,
            explain_trace: trace,
        })
    }
}

pub fn derive_filebase_caps(perms: &BTreeSet<String>, dlp: &FilebaseDlpPolicy) -> Vec<String> {
    let mapping = [
        ("filebase.artifact:read", "read"),
        ("filebase.artifact:preview", "preview"),
        ("filebase.artifact:download", "download"),
        ("filebase.artifact:upload", "upload"),
        ("filebase.artifact:wopi_write", "wopi_write"),
        ("filebase.artifact:agent_write", "agent_write"),
        ("filebase.artifact:delete", "delete"),
    ];
    let mut caps = Vec::new();
    for (perm, cap) in mapping {
        if perms.contains(perm) {
            if cap == "download" && !dlp.allow_download {
                // Double lock: DLP allow_download=false removes 'download' cap!
                continue;
            }
            caps.push(cap.to_string());
        }
    }
    caps
}

pub fn derive_memory_rights(perms: &BTreeSet<String>) -> (MemoryScopeRights, Vec<String>) {
    let mut scopes = MemoryScopeRights::default();
    if perms.contains("memory.personal:rw") {
        scopes.personal = vec!["read".into(), "write".into(), "delete".into()];
    }
    if perms.contains("memory.workspace:read") {
        scopes.workspace.push("read".into());
    }
    if perms.contains("memory.workspace:write") {
        scopes.workspace.push("write".into());
        scopes.workspace.push("delete".into());
    }
    if perms.contains("memory.team:read") {
        scopes.team.push("read".into());
    }
    if perms.contains("memory.team:propose") {
        scopes.team.push("propose".into());
    }
    if perms.contains("memory.team:write") {
        scopes.team.push("write".into());
        scopes.team.push("delete".into());
    }

    let mut admin_perms = Vec::new();
    for p in [
        "memory.proposal:review",
        "memory.seed:execute",
        "memory.ops:debug",
        "memory.team:write",
    ] {
        if perms.contains(p) {
            admin_perms.push(p.to_string());
        }
    }
    (scopes, admin_perms)
}

/// Pure Domain Service: Agent Privilege Attenuation Law
/// `effective_agent_caps = owner_caps ∩ mounted_projects ∩ non-management`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttenuatedSandboxAuthorization {
    pub owner_principal_id: Uuid,
    pub tenant_id: Uuid,
    pub allowed_projects: Vec<Uuid>,
    pub effective_permissions: BTreeSet<String>,
    pub filebase_caps: Vec<String>,
    pub filebase_dlp: FilebaseDlpPolicy,
    pub memory_scopes: MemoryScopeRights,
    pub bifrost_policy: BifrostPolicySpec,
}

pub struct AgentPrivilegeAttenuator;

impl AgentPrivilegeAttenuator {
    pub fn attenuate(
        owner_authz: &EffectiveAuthorization,
        tenant_id: Uuid,
        owner_authorized_projects: &[Uuid],
        requested_mounted_projects: &[Uuid],
    ) -> DomainResult<AttenuatedSandboxAuthorization> {
        let auth_set: BTreeSet<Uuid> = owner_authorized_projects.iter().copied().collect();
        let allowed_projects: Vec<Uuid> = requested_mounted_projects
            .iter()
            .copied()
            .filter(|pid| auth_set.contains(pid))
            .collect();

        if allowed_projects.is_empty() {
            return Err(DomainError::forbidden(
                "owner has no access to any requested mounted project",
                Some("agent.session:write"),
            ));
        }

        // Strip ALL management permissions & dangerous sandbox actions
        let attenuated_perms: BTreeSet<String> = owner_authz
            .effective_permissions
            .iter()
            .filter(|p| !is_management_permission(p))
            .filter(|p| {
                !matches!(
                    p.as_str(),
                    "filebase.artifact:wopi_write" | "filebase.artifact:delete"
                )
            })
            .cloned()
            .collect();

        let filebase_caps = derive_filebase_caps(&attenuated_perms, &owner_authz.filebase_dlp);
        let (mut memory_scopes, _) = derive_memory_rights(&attenuated_perms);
        // Agent runtime can never directly write/delete team shared memory
        memory_scopes
            .team
            .retain(|act| act != "write" && act != "delete");

        // Strip dangerous host-admin MCPs (like mac_host_monitor) inside sandboxes
        let mut bf = owner_authz.bifrost_policy.clone();
        for rule in &mut bf.mcp_acl {
            if rule.mcp_client_name.eq_ignore_ascii_case("mac_host_monitor") {
                rule.tools_to_execute.clear();
            }
        }

        Ok(AttenuatedSandboxAuthorization {
            owner_principal_id: owner_authz.principal_id,
            tenant_id,
            allowed_projects,
            effective_permissions: attenuated_perms,
            filebase_caps,
            filebase_dlp: owner_authz.filebase_dlp.clone(),
            memory_scopes,
            bifrost_policy: bf,
        })
    }
}

/// Pure Domain Guard: prevents disabling or revoking the last active platform_super_admin.
pub struct LastSuperAdminGuard;

impl LastSuperAdminGuard {
    pub fn ensure_not_last(active_super_admin_ids: &[Uuid], target_principal_id: Uuid) -> DomainResult<()> {
        let remaining = active_super_admin_ids
            .iter()
            .filter(|&&id| id != target_principal_id)
            .count();
        if remaining == 0 && active_super_admin_ids.contains(&target_principal_id) {
            return Err(DomainError::InvariantViolation(
                "cannot disable or revoke the last active platform_super_admin".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::PrincipalKind;
    use crate::organization::TenantQuotas;

    #[test]
    fn deny_overrides_allow_and_removes_filebase_download_cap() {
        let user = Principal::new(
            PrincipalKind::Human,
            "zhangsan",
            Some("zhangsan@acme.com".into()),
            "张三",
            None,
        )
        .unwrap();
        let tenant = Tenant::new("acme", "Acme Corp", TenantQuotas::default(), None).unwrap();
        let project_id = Uuid::new_v4();

        let roles = builtin_system_roles();
        let member_role = roles
            .iter()
            .find(|r| r.slug == "project_member")
            .unwrap()
            .clone();
        let deny_dl_role = Role::new_custom(
            Some(tenant.id),
            "deny-download",
            "禁止下载",
            "显式禁止下载原文件",
            ScopeLevel::Tenant,
            vec!["filebase.artifact:download".into()],
            None,
        )
        .unwrap();

        let allow_b = RoleBinding::new(
            user.id,
            &member_role,
            ScopeRef::Project {
                tenant_id: tenant.id,
                project_id,
            },
            BindingEffect::Allow,
            None,
            "manual",
            None,
            None,
        )
        .unwrap();
        let deny_b = RoleBinding::new(
            user.id,
            &deny_dl_role,
            ScopeRef::Tenant {
                tenant_id: tenant.id,
            },
            BindingEffect::Deny,
            None,
            "manual",
            None,
            None,
        )
        .unwrap();

        let mut role_map = BTreeMap::new();
        role_map.insert(member_role.id, member_role);
        role_map.insert(deny_dl_role.id, deny_dl_role);

        let eff = AuthorizationEvaluator::evaluate(
            &user,
            Some(&tenant),
            Some(project_id),
            None,
            &[allow_b, deny_b],
            &role_map,
            &BTreeMap::new(),
            Utc::now(),
        )
        .unwrap();

        assert!(!eff.effective_permissions.contains("filebase.artifact:download"));
        assert!(!eff.filebase_caps.contains(&"download".to_string()));
        assert!(!eff.filebase_dlp.allow_download);
        assert!(eff.filebase_caps.contains(&"read".to_string()));
        assert!(eff.filebase_caps.contains(&"upload".to_string()));
    }

    #[test]
    fn agent_attenuator_strips_management_and_intersects_projects() {
        let admin = Principal::new(PrincipalKind::Human, "laowang", None, "老王", None).unwrap();
        let tenant = Tenant::new("acme", "Acme", TenantQuotas::default(), None).unwrap();
        let p_a = Uuid::new_v4();
        let p_b = Uuid::new_v4();
        let super_role = builtin_system_roles()
            .into_iter()
            .find(|r| r.slug == "platform_super_admin")
            .unwrap();
        let b = RoleBinding::new(
            admin.id,
            &super_role,
            ScopeRef::Platform,
            BindingEffect::Allow,
            None,
            "system",
            None,
            None,
        )
        .unwrap();
        let mut role_map = BTreeMap::new();
        role_map.insert(super_role.id, super_role);

        let eff = AuthorizationEvaluator::evaluate(
            &admin,
            Some(&tenant),
            Some(p_a),
            None,
            &[b],
            &role_map,
            &BTreeMap::new(),
            Utc::now(),
        )
        .unwrap();

        let att = AgentPrivilegeAttenuator::attenuate(&eff, tenant.id, &[p_a], &[p_a, p_b]).unwrap();
        assert_eq!(att.allowed_projects, vec![p_a]);
        assert!(!att.effective_permissions.contains("cp.tenant:manage"));
        assert!(!att.effective_permissions.contains("bifrost.provider:manage"));
        assert!(!att.effective_permissions.contains("memory.proposal:review"));
        assert!(!att.memory_scopes.team.contains(&"write".to_string()));
        assert!(!att.filebase_caps.contains(&"delete".to_string()));
    }

    #[test]
    fn tenant_custom_role_rejects_platform_only_permission() {
        let res = Role::new_custom(
            Some(Uuid::new_v4()),
            "sneaky-admin",
            "越权角色",
            "",
            ScopeLevel::Tenant,
            vec!["bifrost.provider:manage".into()],
            None,
        );
        assert!(matches!(res, Err(DomainError::InvariantViolation(_))));
    }

    #[test]
    fn last_super_admin_guard_blocks_self_lockout() {
        let only_admin = Uuid::new_v4();
        assert!(LastSuperAdminGuard::ensure_not_last(&[only_admin], only_admin).is_err());
        let second = Uuid::new_v4();
        assert!(LastSuperAdminGuard::ensure_not_last(&[only_admin, second], only_admin).is_ok());
    }
}
