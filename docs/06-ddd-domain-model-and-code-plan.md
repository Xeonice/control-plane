# 06. 领域驱动设计（DDD）实体规划与工程编码蓝图

> **30 秒看懂本章**：
> 写一个控制面最怕写成「所有逻辑塞在几个大 Service 里互相乱改表」的大泥球——改一行鉴权代码把 Bifrost 同步弄挂、冻结账号时漏掉撤权或错删最后一位超管。
> 本章用 **DDD（领域驱动设计）** 把准备写的代码切得清清楚楚：
> - **战略上**切为 **6 个限界上下文（Bounded Context）**，15 张数据库表**严格一表一主、绝不跨区乱写**；
> - **战术上**定义 **13 个聚合根（Aggregate Root）+ 2 个聚合内实体**、清晰的值对象（Value Object）、纯函数领域服务（Domain Service）和标准领域事件（Domain Event），精确一一映射到 **15 张 PG 表**；
> - **工程上**直接映射为 Rust **六边形 / 整洁分层 8-Crate 架构**——核心领域层（`cp-domain`）**零数据库、零 HTTP 依赖**，所有权限裁决与安全铁律毫秒级跑完单测后再接数据库和网关。

---

## 一、战略设计：6 大限界上下文与上下文映射（Context Map）

我们先按业务变化频率和职责边界，把 `control-plane` 切成 **6 块互不越界的地盘**（其中 **`authorization`（授权与策略）** 是整个系统的核心域 Core Domain）：

```mermaid
flowchart TB
    subgraph Core["核心域（Core Domain）"]
        AUTHZ["BC-3 · authorization<br/>授权与策略上下文<br/>Role · PolicyProfile · RoleBinding<br/>5步裁决器 · Agent衰减器"]
    end

    subgraph Supporting["支撑域（Supporting Domains）"]
        ID["BC-1 · identity<br/>身份与认证上下文<br/>Principal · AuthSession<br/>AccessToken · IdpProvider"]
        ORG["BC-2 · organization<br/>组织与空间上下文<br/>Tenant · Project"]
        TOK["BC-4 · token_issuance<br/>签票与密钥环上下文<br/>SigningKey(Ed25519)<br/>4类门票与沙箱包签发"]
        SYNC["BC-5 · governance_sync<br/>下级治理编排上下文<br/>BifrostBinding · OutboxMessage<br/>4端防腐层(ACL) · 5m漂移自愈"]
    end

    subgraph Generic["通用域（Generic Domain）"]
        AUD["BC-6 · audit<br/>统一不可变审计上下文<br/>AuditRecord (Append-Only)<br/>脱敏Diff + 4端审计回流"]
    end

    ID -->|"PrincipalId / AuthzEpoch<br/>事件: PrincipalDisabled"| AUTHZ
    ORG -->|"TenantId / ProjectId<br/>事件: ProjectCreated"| AUTHZ
    AUTHZ -->|"EffectiveAuthorization<br/>AttenuatedSandboxAuthz"| TOK
    ID & ORG & AUTHZ -->|"领域事件 → 同事务写 Outbox"| SYNC
    SYNC -->|"隔离 Bifrost VK (查询)"| TOK
    ID & ORG & AUTHZ & TOK & SYNC -.->|"不可变审计快照 (Before/After)"| AUD
```

### 一张表看懂：6 个上下文与 15 张 PG 表的一一独占关系（绝不共享写表！）

| 编号 | 限界上下文 | 领域定位 | 大白话一句话职责 | 独占 PostgreSQL 表（共 15 张） | 上下游关系模式 |
| :---: | :--- | :---: | :--- | :--- | :--- |
| **BC-1** | `identity` | 支撑域 | 管「你是谁」与「你怎么登录」（本地账密/MFA/SSO/会话/PAT/撤权版本号） | `principals`、`local_credentials`、`idp_providers`、`idp_links`、`auth_sessions`、`access_tokens`（6） | 上游（发布身份生命周期事件） |
| **BC-2** | `organization` | 支撑域 | 管「有哪些公司」与「公司里有哪些项目」，输出全网统一 UUID | `tenants`、`projects`（2） | 上游（发布租户/项目生命周期事件） |
| **BC-3** | `authorization` | **核心域** | **大脑**：管角色、策略模板、绑定关系，纯内存算出最终权限与 Agent 衰减结果 | `roles`、`role_bindings`、`policy_profiles`（3） | 核心消费 BC-1/BC-2，输出裁决模型给 BC-4/BC-5 |
| **BC-4** | `token_issuance` | 支撑域 | **防伪印钞厂**：管 Ed25519 密钥环、暴露 JWKS、签发 4 类标准门票与沙箱包 | `signing_keys`（1） | 下游（消费 BC-3 裁决结果签票） |
| **BC-5** | `governance_sync` | 支撑域 | **外交与遥控器**：经防腐层翻译并推送到 4 个下级（Bifrost VK 同步、秒级撤权、漂移自愈） | `bifrost_bindings`、`outbox_events`（2） | **防腐层 ACL**（隔离 4 个外部服务协议差异） |
| **BC-6** | `audit` | 通用域 | **黑匣子**：只追加记录控制面变更前后 Diff，并汇聚 4 端回流审计 | `audit_events`（1，按月分区） | 订阅全部上下文的审计事件（Append-Only） |

> **设计铁律**：跨上下文**严禁直接互相引用实体对象或做跨区 SQL JOIN 写操作**，统一通过 **强类型 ID（`PrincipalId` / `TenantId` / `ProjectId`）+ 只读查询端口 + 领域事件** 协作。

---

## 二、战术设计：13 个聚合根、2 个子实体、值对象与完整关系图

### 2.1 全局核心聚合关系图（Class Diagram）

```mermaid
classDiagram
    %% BC-1: identity
    class Principal {
        <<AggregateRoot>>
        +PrincipalId id
        +PrincipalKind kind
        +Username username
        +Option~Email~ email
        +PrincipalStatus status
        +AuthzEpoch authz_epoch
        +disable() PrincipalDisabled
        +bump_epoch() AuthzEpochBumped
        +verify_password() Result
    }
    class LocalCredential {
        <<Entity>>
        +PasswordHash password_hash
        +Option~EncryptedTotp~ mfa
        +u32 failed_attempts
        +Option~DateTime~ locked_until
        +record_failure()
        +verify_totp()
    }
    class IdpLink {
        <<Entity>>
        +IdpProviderId provider_id
        +String external_sub
        +Vec~String~ external_groups
    }
    class AuthSession {
        <<AggregateRoot>>
        +SessionId id
        +PrincipalId principal_id
        +TokenFamilyId family_id
        +RefreshTokenHash token_hash
        +rotate() Result
        +detect_reuse_and_revoke_family()
    }
    class AccessToken {
        <<AggregateRoot>>
        +AccessTokenId id
        +PrincipalId principal_id
        +TokenPrefix prefix
        +TokenHash hash
        +TokenScopeConstraint constraint
        +revoke()
    }
    class IdpProvider {
        <<AggregateRoot>>
        +IdpProviderId id
        +IdpSlug slug
        +IdpProtocol protocol
        +Vec~GroupRoleMapping~ mappings
    }

    %% BC-2: organization
    class Tenant {
        <<AggregateRoot>>
        +TenantId id
        +TenantSlug slug
        +TenantStatus status
        +TenantQuotas quotas
        +suspend() TenantSuspended
    }
    class Project {
        <<AggregateRoot>>
        +ProjectId id
        +TenantId tenant_id
        +ProjectSlug slug
        +ProjectStatus status
        +EnabledServices services
        +archive() ProjectArchived
    }

    %% BC-3: authorization
    class Role {
        <<AggregateRoot>>
        +RoleId id
        +Option~TenantId~ tenant_id
        +ScopeLevel scope_level
        +bool is_system
        +PermissionSet permissions
        +update_permissions()
    }
    class PolicyProfile {
        <<AggregateRoot>>
        +PolicyProfileId id
        +Option~TenantId~ tenant_id
        +BifrostPolicySpec bifrost
        +FilebaseDlpPolicy filebase_dlp
        +AgentLimitsSpec agent_limits
        +u32 version
        +policy_hash() PolicyHash
    }
    class RoleBinding {
        <<AggregateRoot>>
        +BindingId id
        +PrincipalId principal_id
        +RoleId role_id
        +ScopeRef scope
        +BindingEffect effect
        +Option~PolicyProfileId~ policy_override_id
        +Option~DateTime~ expires_at
    }

    %% BC-4: token_issuance
    class SigningKey {
        <<AggregateRoot>>
        +KeyId kid
        +PublicJwk public_jwk
        +EncryptedPrivateKey private_key_enc
        +SigningKeyStatus status
        +demote_to_verify_only()
        +retire()
    }

    %% BC-5: governance_sync
    class BifrostBinding {
        <<AggregateRoot>>
        +BifrostBindingId id
        +BifrostEntityKind entity_kind
        +TargetRef target
        +String bifrost_object_id
        +Option~EncryptedVk~ vk_enc
        +PolicyHash desired_hash
        +Option~PolicyHash~ applied_hash
        +SyncStatus sync_status
        +mark_synced()
        +mark_drift()
    }
    class OutboxMessage {
        <<AggregateRoot>>
        +OutboxId id
        +String event_type
        +String aggregate_key
        +Value payload
        +OutboxStatus status
        +schedule_retry()
    }

    %% BC-6: audit
    class AuditRecord {
        <<AggregateRoot>>
        +AuditId id
        +SourceService source
        +ActorRef actor
        +ResourceRef resource
        +AuditOutcome outcome
        +Option~RedactedStateDiff~ diff
    }

    Principal *-- "0..1" LocalCredential : 强组合
    Principal *-- "0..*" IdpLink : 强组合
    Principal "1" ..> "0..*" AuthSession : ID引用
    Principal "1" ..> "0..*" AccessToken : ID引用
    IdpProvider "1" ..> "0..*" IdpLink : ID引用

    Tenant "1" ..> "0..*" Project : ID引用
    Principal "1" ..> "0..*" RoleBinding : 被授权主体
    Role "1" ..> "0..*" RoleBinding : 授予角色
    PolicyProfile "0..1" ..> "0..*" RoleBinding : 附着策略覆写
    PolicyProfile "0..1" ..> "0..*" Role : 默认策略
    Tenant "0..1" ..> "0..*" RoleBinding : 租户作用域
    Project "0..1" ..> "0..*" RoleBinding : 项目作用域

    Tenant "0..1" ..> "0..1" BifrostBinding : Customer映射
    Project "0..1" ..> "0..1" BifrostBinding : Team映射
    Principal "0..1" ..> "0..*" BifrostBinding : 隔离VK映射
```

> **看图小窍门**：
> - **实心菱形（`*--`）** 表示聚合内部强组合（如 `Principal` 与 `LocalCredential`、`IdpLink` 同生共死，必须经由聚合根方法修改）；
> - **虚线箭头（`..>`）** 表示跨聚合的**纯 ID 引用**（不直接嵌套对象，避免一次加载整棵树导致锁竞争与内存爆炸）。

---

### 2.2 逐上下文拆解：实体、值对象与必须死守的业务铁律（Invariants）

#### BC-1：`identity`（身份与认证上下文）

| 聚合根 | 内部实体 / 核心值对象 | 必须死守的业务铁律（代码层强校验） | 发出的领域事件 |
| :--- | :--- | :--- | :--- |
| **`Principal`**<br>（统一账号主体） | **内部实体**：`LocalCredential`、`IdpLink`<br>**值对象**：`PrincipalId`、`PrincipalKind(Human\|ServiceAccount)`、`Username`、`Email`、`PrincipalStatus`、`AuthzEpoch` | 1. `ServiceAccount` 严禁绑定 `LocalCredential`（不可密码登录）；<br>2. 密码提交连续错 5 次锁定 15 分钟（仅计登录提交，不计普通 401）；<br>3. 禁用/冻结账号必须递增 `authz_epoch + 1`；<br>4. 配合 `LastSuperAdminGuard`，严禁冻结最后一个活跃平台超管。 | `PrincipalCreated`<br>`PrincipalDisabled`<br>`PrincipalUnlocked`<br>`AuthzEpochBumped` |
| **`AuthSession`**<br>（浏览器会话链） | **值对象**：`SessionId`、`TokenFamilyId`、`RefreshTokenHash`、`AuthMethod`、`ClientFingerprint` | 1. Refresh Token 严格一次性轮换；<br>2. **盗用检测铁律**：若收到已被替换过的旧 Refresh Token，立刻吊销整个 `TokenFamilyId` 链条并记安全告警事件。 | `SessionEstablished`<br>`SessionRotated`<br>`SessionFamilyCompromised` |
| **`AccessToken`**<br>（PAT / 服务钥匙） | **值对象**：`AccessTokenId`、`TokenPrefix`（如 `cp_pat_8f3a`）、`TokenHash`、`TokenScopeConstraint` | 1. 数据库永不存明文，明文仅创建时返回一次；<br>2. 过期或吊销后永不可重新激活；<br>3. 实际权限 = `TokenScopeConstraint ∩ 所属 Principal 实时权限`。 | `AccessTokenIssued`<br>`AccessTokenRevoked` |
| **`IdpProvider`**<br>（外部企业身份源） | **值对象**：`IdpProviderId`、`IdpSlug`、`IdpProtocol(Oidc\|OAuth2\|Ldap)`、`GroupRoleMapping[]`、`EncryptedSecrets` | 1. 客户端密钥与 LDAP Bind 密码必须 AES-256-GCM 密文存储；<br>2. 停用后禁止新登录，但保留历史 `IdpLink` 便于恢复与审计。 | `IdpProviderConfigured`<br>`IdpGroupsSynced` |

---

#### BC-2：`organization`（组织与空间上下文）

| 聚合根 | 核心值对象 | 必须死守的业务铁律 | 发出的领域事件 |
| :--- | :--- | :--- | :--- |
| **`Tenant`**<br>（租户 / 公司） | `TenantId`、`TenantSlug`、`TenantStatus(Active\|Suspended\|Archived)`、`TenantQuotas` | 1. `slug` 全局唯一且仅允许 `[a-z0-9-]`；<br>2. 租户 `Suspended` 后阻断其全部成员签票与业务操作，并触发停用该租户下 Bifrost Customer/VK；<br>3. 配额数值必须非负。 | `TenantCreated`<br>`TenantSuspended`<br>`TenantQuotasUpdated` |
| **`Project`**<br>（项目空间真源） | `ProjectId`（**四端同号 UUID**）、`TenantId`、`ProjectSlug`、`ProjectStatus`、`EnabledServices`、`DefaultPolicyId` | 1. 同一租户内 `slug` 唯一；<br>2. 归档（`Archived`）后禁止新启沙箱、禁止新上传文件，但允许审计只读查阅；<br>3. 创建/修改默认 DLP 或归档时，必须发出事件驱动 Filebase 与 Bifrost 同步。 | `ProjectCreated`<br>`ProjectUpdated`<br>`ProjectArchived` |

---

#### BC-3：`authorization`（授权与策略上下文 · **核心域**）

| 聚合根 / 领域服务 | 核心值对象与结构 | 必须死守的业务铁律 | 发出的领域事件 |
| :--- | :--- | :--- | :--- |
| **`Role`**<br>（角色定义） | `RoleId`、`RoleSlug`、`ScopeLevel(Platform\|Tenant\|Project)`、`PermissionSet`、`is_system` | 1. 7 个系统内置角色（`is_system=true`）**禁止删除、禁止改 `slug`**；<br>2. **防越权提权铁律**：租户级自定义角色严禁包含 `Platform` 专属权限码（`cp.tenant:manage`、`cp.idp:manage`、`bifrost.provider:manage` 等），构造时直接拒绝！ | `RoleCreated`<br>`RolePermissionsChanged`<br>`RoleDeleted` |
| **`PolicyProfile`**<br>（策略模板） | `PolicyProfileId`、`BifrostPolicySpec`、`FilebaseDlpPolicy`、`AgentLimitsSpec`、`PolicyVersion`、`PolicyHash` | 1. 模型白名单、MCP 工具白名单、预算、RPM/TPM 均做结构化强类型校验；<br>2. 每次保存自动递增 `version` 并计算确定性 `PolicyHash`，用于检测 Bifrost 是否漂移。 | `PolicyProfileCreated`<br>`PolicyProfileUpdated` |
| **`RoleBinding`**<br>（授权绑定） | `BindingId`、`ScopeRef`（**Rust Enum 强制三态互斥**）、`BindingEffect(Allow\|Deny)`、`BindingSource`、`ExpiresAt` | 1. `ScopeRef` 用类型系统锁死：`Platform` 无租户/项目、`Tenant(tid)` 无项目、`Project(tid, pid)` 两者齐备；<br>2. 绑定范围层级必须与 `Role.scope_level` 匹配；<br>3. `ExpiresAt` 过期后裁决器自动忽略（支持临时提权 2 小时自动收回）。 | `RoleBindingGranted`<br>`RoleBindingRevoked`<br>`ExplicitDenyApplied` |
| **`AuthorizationEvaluator`**<br>*(纯领域服务)* | 输入只读快照 → 输出 **`EffectiveAuthorization`**（含 `ExplainTrace` 命中原因） | 严格执行 **5 步裁决**：① 校验主体与租户均为 `Active` → ② 收集三层未过期绑定 → ③ Allow 并集减去 **Deny 一票否决** → ④ 合并策略（DLP 取最严：`allow_download` 任一为 false 即禁下载）→ ⑤ 输出可供 RBAC Simulator 展示的完整溯源明细。 | *(纯无状态计算)* |
| **`AgentPrivilegeAttenuator`**<br>*(纯领域服务)* | 输入 `EffectiveAuthorization + MountedProjects` → 输出 **`AttenuatedSandboxAuthz`** | **Agent 权限衰减铁律**：强制剥离全部 `cp.*` 与 `bifrost.*:manage` 权限、剥离 `filebase` `wopi_write`/`delete`（除非显式放开）与 `memory` `team:write`/`proposal:review`、把 `allowed_projects` 收缩到本次挂载交集。 | *(纯无状态计算)* |
| **`LastSuperAdminGuard`**<br>*(领域守卫服务)* | 校验平台活跃 `platform_super_admin` 计数 | 任何冻结超管或撤销其超管绑定的命令，若导致活跃超管数归零，**强拒绝操作**，防止系统自锁。 | *(守卫拦截)* |

---

#### BC-4：`token_issuance`（非对称签票与密钥环上下文）

| 聚合根 / 领域服务 | 核心值对象 | 必须死守的业务铁律 | 发出的领域事件 |
| :--- | :--- | :--- | :--- |
| **`SigningKey`**<br>（Ed25519 密钥环） | `KeyId(kid)`、`PublicJwk`、`EncryptedPrivateKey`、`SigningKeyStatus(Active\|VerifyOnly\|Retired)` | 1. 全系统任意时刻有且仅有 **1 把 `Active`** 密钥；<br>2. 轮换时先生成新密钥置 `Active`，旧密钥降为 `VerifyOnly` 并保留 ≥ 24 小时才允许 `Retired`，确保下游双公钥无缝验签；<br>3. 私钥只以 AES-256-GCM 密文落库。 | `SigningKeyRotated`<br>`SigningKeyRetired` |
| **`TokenMintingService`**<br>*(领域服务)* | 输出：`SessionTokenPair`、`FilebaseCapabilityToken`、`MemoryCapabilityToken`、`SandboxTokenBundle` | 1. 必须按目标服务精确写入 `aud` 与 `typ`（防令牌跨服务混用）；<br>2. 若 `FilebaseDlpPolicy.allow_download == false`，签票时**强制同时从 `caps` 移除 `"download"`**；<br>3. 沙箱票 `sub` 固定写入真实主人 `owner_principal_id`，附 `actor_type="agent_runtime"`。 | `SandboxBundleMinted` |

---

#### BC-5：`governance_sync`（下级治理编排与撤权同步上下文）

| 聚合根 / 领域服务 | 核心值对象与端口 | 必须死守的业务铁律 | 发出的领域事件 |
| :--- | :--- | :--- | :--- |
| **`BifrostBinding`**<br>（Bifrost 对象映射） | `BifrostEntityKind(Customer\|Team\|VkUserCli\|VkUserProject\|VkService)`、`BifrostObjectId`、`EncryptedVk`、`desired_hash` vs `applied_hash`、`SyncStatus` | 1. 期望哈希与已应用哈希不等时必入待同步队列；<br>2. 仅管理带 `cp:` 前缀与 `managed_by=control-plane` 的对象；<br>3. 轮换 VK 时依赖 Bifrost 10 分钟冷却期实现零停机切换。 | `BifrostObjectSynced`<br>`BifrostDriftDetected`<br>`BifrostVkRotated` |
| **`OutboxMessage`**<br>（事务发件箱） | `OutboxId`、`AggregateKey`（串行分桶键）、`RetrySchedule`、`OutboxStatus` | 1. **同桶严格串行、异桶高并发**（如同一 VK 的更新与停用按时间先后顺序执行，绝不乱序覆盖）；<br>2. 超出最大重试次数进入 `DeadLetter` 触发运维告警。 | `OutboxDeadLettered` |
| **`BifrostPolicyCompiler`** & **`DriftReconciler`**<br>*(领域服务)* | **防腐层 Ports**：`BifrostGatewayPort`、`FilebaseEnginePort`、`AgentPlatformPort`、`MemoryEnginePort` | 1. `Compiler` 纯函数把 `PolicyProfile` 确定性编译为 Bifrost JSON 并算 SHA-256（字段排序一致，杜绝假漂移）；<br>2. `Reconciler` 每 5 分钟比对实际状态，发现私改或漏同步自动强刷回控制面期望状态。 | `BifrostDriftRemediated` |
| **`RevocationFanOutCoordinator`**<br>*(应用/领域编排)* | 4 路并发撤权协调器 | 冻结/撤权时同时推 Redis `authz_epoch` + 并发调用 `agent-platform` / `filebase` / `mem0` / `bifrost`，任一路失败自动留 Outbox 退避补发。 | `GlobalRevocationDispatched` |

---

#### BC-6：`audit`（统一不可变审计上下文）

| 聚合根 / 领域服务 | 核心值对象 | 必须死守的业务铁律 |
| :--- | :--- | :--- |
| **`AuditRecord`**<br>（只追加不可变记录） | `AuditId`、`SourceService`、`ActorRef`、`ResourceRef`、`AuditOutcome`、`RedactedStateDiff(before, after)` | 1. 领域模型**不定义任何修改或删除方法**（代码层 + DB 权限层双重不可变）；<br>2. 落库前强制经 `SensitiveFieldRedactor` 递归擦除 `password`/`secret`/`token`/`vk`/`private_key` 等敏感字段；<br>3. 既接控制面本地变更（同事务写库），也接 4 端异步回流批次（按 `id` 幂等去重）。 |

---

## 三、跨聚合一致性：如何做到“单事务干净 + 全网 1 秒一致”？

DDD 有一条黄金准则：**一个数据库事务只修改一个核心聚合根（加上同事务的 Outbox 与 Audit 追加），跨聚合与跨服务同步全部靠领域事件异步驱动。**

下面用最关键的两个真实命令，展示整条调用链怎么跑，既不锁死数据库、又绝不丢单：

### 场景 1：管理员点击「冻结离职员工张三」（`FreezePrincipalCommand`）

```text
[HTTP POST /api/v1/principals/{id}/disable] (已过 Type-to-Confirm 与 cp.user:manage 校验)
  │
  ▼  cp-app :: FreezePrincipalHandler
  ├── 1. 调用 LastSuperAdminGuard：确认不是最后一位活跃平台超管
  ├── 2. 开启单个 PostgreSQL 事务 (BEGIN)
  │     ├── a) 加载 Principal 聚合 → principal.disable()
  │     │      └─ 状态变 Disabled，authz_epoch + 1，产出事件 PrincipalDisabled
  │     ├── b) 批量标记该 principal 的 AuthSession & AccessToken 为 revoked
  │     ├── c) 写入 outbox_events (event_type="principal.revoked", aggregate_key="principal:{id}")
  │     └── d) 写入 audit_events (含脱敏 before/after 状态快照)
  └── 3. 提交事务 (COMMIT) ──► 立刻给管理台返回 200 OK（响应 < 30ms）
  │
  ▼  cp-worker :: Outbox 消费循环（< 100ms 内抢占）
  ├── 4. 写控制面 Redis：authz_epoch:{id} = new_epoch
  └── 5. 并发 4 路通过防腐层（ACL）执行紧急断电：
        ├── AgentPlatformPort  → POST /internal/auth/revoke (断 WS + 暂停沙箱)
        ├── FilebaseEnginePort → POST /internal/tokens/revoke (Redis 拉黑旧票)
        ├── MemoryEnginePort   → POST /internal/auth/revoke (Redis 拉黑旧票)
        └── BifrostGatewayPort → 查询该人所有 BifrostBinding → PUT /virtual-keys/{id} {is_active:false}
```

### 场景 2：管理员修改「标准开发策略模板」（`UpdatePolicyProfileCommand`）

```text
[HTTP PUT /api/v1/policy-profiles/{id}] (校验 cp.role:manage / 策略管理权限)
  │
  ▼  cp-app :: UpdatePolicyProfileHandler
  ├── 1. 加载 PolicyProfile 聚合 → policy.update_spec(new_spec)
  │      └─ 强校验模型/MCP/预算/DLP → version + 1 → 算出新 desired_policy_hash
  ├── 2. 开启单个 PostgreSQL 事务 (BEGIN)
  │     ├── a) 保存 PolicyProfile
  │     ├── b) 写入 outbox_events (event_type="policy_profile.updated", payload={profile_id, version})
  │     └── c) 写入 audit_events (记录策略变更前后完整 JSON Diff)
  └── 3. 提交事务 (COMMIT)
  │
  ▼  cp-worker :: Outbox 消费循环
  ├── 4. 查出所有受该模板影响的成员与项目 (RoleBinding / Project)
  ├── 5. 对每个受影响的 BifrostBinding 重算期望策略哈希，拆分独立 Outbox 任务按 vk 桶更新 Bifrost
  └── 6. 若 Filebase DLP 变严（如 allow_download 从 true → false），向 filebase 推轻量撤权促使浏览器静默换新票
```

---

## 四、工程编码规划：准备写什么代码？（Rust 8-Crate 分层映射）

严格遵循 **整洁架构依赖反转铁律**（外层依赖内层，**核心领域层 `cp-domain` 零外部框架依赖**）：

```text
                 ┌─────────────────────────────────────────┐
                 │  交付层 (Delivery)                       │
                 │  cp-server (Axum/utoipa/SPA) · cp-worker│
                 │  web/ (React 19 · design-spec --ah-*)   │
                 └────────────────────┬────────────────────┘
                                      ▼
                 ┌─────────────────────────────────────────┐
                 │  应用层 (Application Use Cases)          │
                 │  cp-app (Command/Query Handlers · Tx编排)│
                 └──────────┬──────────────────┬───────────┘
                            ▼                  ▼
        ┌──────────────────────────┐  ┌─────────────────────────────┐
        │ 基础设施层 (Adapters)     │  │ 核心领域层 (Pure Domain)     │
        │ cp-infra-pg (SQLx/Redis) │─►│ cp-domain (6 BC · 14 聚合根  │
        │ cp-connectors (4端ACL/IdP│─►│ 值对象 · 5步裁决器 · 领域事件 │
        │ cp-crypto (Ed25519/AES)  │  │ Repository & Port Traits)   │
        └──────────────────────────┘  └─────────────────────────────┘
        
        独立共享交付包（给下游服务直接复用）：
        ├── crates/cp-auth-sdk       (Rust: JWKS 缓存验签 + Redis 撤权 + Trusted 提取器)
        └── packages/cp-auth-sdk-ts  (TS:   同构验签包，供 agent-platform apps/hub & DSH)
```

### 逐模块交付物规划（对应 M0 → M4 编码路线）

| 阶段 | 本阶段要写的核心 Crate / 模块 | 对应 DDD 内容 | 完成即验收的硬指标 |
| :---: | :--- | :--- | :--- |
| **M0** | `crates/cp-domain`（全部 6 BC 值对象与聚合骨架）<br>`crates/cp-crypto`（Ed25519/Argon2id/TOTP/AES-GCM/脱敏器）<br>`crates/cp-infra-pg`（`0001_init.sql` 15 表 + 连接池 + 首次自举）<br>`deploy/docker-compose/` | 锁定 13 个聚合根 + 2 个子实体类型、15 表 Schema、密钥环与加密底座 | `cargo test -p cp-domain -p cp-crypto` 全绿；空库迁移幂等；`/.well-known/jwks.json` 吐出公钥 |
| **M1** | `crates/cp-domain`（补齐 `AuthorizationEvaluator`、`AgentPrivilegeAttenuator`、`LastSuperAdminGuard`）<br>`crates/cp-app`（AuthN 登录/MFA/Refresh/PAT + IAM CRUD + 权限模拟 Use Cases）<br>`crates/cp-connectors`（OIDC/OAuth2/LDAP 适配器）<br>`crates/cp-auth-sdk` & `packages/cp-auth-sdk-ts` | **完整交付 BC-1 + BC-2 + BC-3 + BC-4 + BC-6 核心**与下游共享 SDK | 覆盖全部业务铁律单测（Deny 一票否决、Agent 衰减、Refresh 重放吊销整链、禁删最后超管）；两套 SDK 发布可用 |
| **M2** | `crates/cp-connectors/src/bifrost.rs`（`BifrostGatewayPort`）<br>`crates/cp-domain/src/governance_sync/`（`BifrostPolicyCompiler`、`BifrostBinding`）<br>`crates/cp-worker`（Outbox 消费者 + 5 分钟 `DriftReconciler`）<br>`crates/cp-server/src/routes/bifrost_proxy.rs`（`:15000` RBAC 代理 + 租户行过滤 + Diff 审计）<br>`cp-ctl bifrost adopt`（现网 4 VK 收编 CLI） | **完整交付 BC-5 的 Bifrost 双平面接管** | 改策略 1 秒同步 Bifrost；手改受管 VK 5 分钟自愈；普通成员调 `mac_host_monitor` 被 `403` 拦截 |
| **M3** | `crates/cp-connectors/src/{agent_platform,filebase,mem0}.rs`<br>`crates/cp-app`（`MintSandboxBundleUseCase`、`RevocationFanOutCoordinator`、`AuditIngestUseCase`）<br>同步按 `docs/HANDOFF.md` 联调改造 3 个业务服务 | **打通 4 端防腐层 ACL、秒级 4 路拉闸与审计汇聚** | 「张三的一天」6 幕 E2E 自动测试全通过；冻结账号 **< 1 秒** 4 端全拦截并暂停活跃沙箱 |
| **M4** | `web/`（React 19 统一管理台 7 大模块：`--ah-*` 双主题、紧凑 RBAC 矩阵、RBAC Simulator、Type-to-Confirm、Audit DiffViewer、Bifrost 治理页、个人凭证自服务）<br>`rust-embed` 单镜像打包 + 离线交付包 + 灾备脚本 | **完整交付统一管理台与生产级运维闭环** | Light/Dark 双主题 WCAG AA 验收通过；「删库 → `pg_restore` + `CP_MASTER_KEK` → 全量对账」演练通过 |

---

## 五、本轮规划拍板确认点（开始写 M0 前核对这 3 件事）

整套 DDD 实体、聚合铁律、表归属与 8-Crate 分层已完全对齐：
1. **6 个限界上下文与 13 个聚合根（+ 2 个聚合内实体）**是否覆盖了你脑中所有的控制面核心概念（有没有希望新增的实体，例如「审批工单」或「组织部门」——当前默认采用之前确认的三层 `Platform → Tenant → Project`）？
2. **核心领域层 `cp-domain` 保持纯 Rust 无框架依赖**（便于 100% 单元测试 RBAC 裁决、Agent 衰减与 Bifrost 策略编译）是否符合你的代码工程预期？
3. 确认后，下一步我们就可以直接启动 **M0**：初始化 Cargo Workspace、落地 `migrations/0001_init.sql`（15 张表）、写出 `cp-domain` 核心实体与 `cp-crypto` 底座并跑通第一批单测！
