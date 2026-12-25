# 03. 四大下辖服务完全接管契约（含「张三的一天」全链路演示）

> **30 秒看懂本章**：
> 这章专门解决「图纸怎么落地到 4 个真实运行的服务里」。
> 我们先用一个完全没有黑话的故事——**「研发工程师张三从入职到离职的一天」**——把 4 个服务如何协同讲透；然后再逐一给出 `agent-platform`、`filebase`、`mem0`、本机 `bifrost` 的精确接口协议、现有代码改造点和现网存量迁移清单。

---

## 0. 先看一个真实故事：「张三的一天」（1 分钟串通全链路）

假设「甲公司（`tenant_acme`）」接入了基准用户控制面，里面有 **租户管理员李敏** 和 **研发工程师张三**。

```mermaid
sequenceDiagram
    autonumber
    participant ZS as "张三 (浏览器 / DSH / 沙箱)"
    participant CP as "User Control Plane (总控)"
    participant AP as "agent-platform (hub-server)"
    participant FB as "filebase (产物空间)"
    participant MM as "mem0 (viking-bridge)"
    participant BF as "本机 Bifrost (:15000 / :8088)"

    Note over CP,BF: 第 1 幕：入职授权（李敏把张三拉进「支付项目」当 project_member）
    CP->>BF: Outbox 自动同步：建 Team(支付项目) + 为张三签发隔离 VK (限模型/MCP/$50预算)

    Note over ZS,AP: 第 2 幕：登录并启动云端沙箱
    ZS->>CP: 1. 飞书 SSO 或本地账密+MFA 登录
    CP-->>ZS: 下发短效 Session JWT (Ed25519 签名)
    ZS->>AP: 2. 持 Session JWT 请求创建「支付项目」沙箱
    AP->>CP: 3. 内网 Trusted 请求为本次沙箱签发三件套凭证
    CP-->>AP: 返回：衰减版 SANDBOX_JWT + 张三的支付项目隔离 VK + Filebase/Memory 门票
    AP-->>ZS: 4. 拉起沙箱，把三件套注入 /run/dsh/session.env

    Note over ZS,BF: 第 3 幕：日常干活（文件 + 记忆 + 模型/MCP）
    ZS->>FB: 5. 持 Filebase 门票上传财报 PDF / Collabora 在线改 Word（带张三水印、禁下载）
    ZS->>MM: 6. 持 Memory 门票读三层记忆、写项目记忆、提交团队记忆提案
    ZS->>BF: 7. 沙箱/CLI 持张三的隔离 VK 调 deepseek-v4 与 context7 MCP（想调管理员 MCP 直接 403）

    Note over CP,BF: 第 4 幕：张三离职 —— 李敏点下「冻结账号」（< 1 秒全网封杀）
    CP->>CP: 事务写 status=disabled + authz_epoch+1 + 吊销所有 Refresh/PAT + 写 Outbox
    par 并发广播秒级撤权（< 500ms）
        CP->>AP: POST /internal/auth/revoke（踢断 WS 终端 + 暂停张三的活跃沙箱）
        CP->>FB: POST /internal/tokens/revoke（Redis 拉黑，旧门票立刻 401）
        CP->>MM: POST /internal/auth/revoke（Redis 拉黑，记忆读写立刻 401）
        CP->>BF: PUT /api/governance/virtual-keys/{id} {is_active: false}（模型与 MCP 立刻 401）
    end
```

看完这 4 幕，你就完全明白了控制面“完全接管 RBAC”的真正含义：**4 个服务不需要知道李敏怎么操作界面、也不需要查用户表，它们只做两件事——「启动/平时认控制面的钢印与策略，收到撤权通知时立刻关门」**。

---

## 1. 服务一：`agent-platform` 接管契约（同时覆盖 TS `apps/hub` 与 Rust `hub-server`）

> 核对基准：`agent-hub`（Rust `hub-server` v2.4 + `hub-console`）及其共享数据库表与 HTTP/JWT 契约。

### 1.1 现状问题与接管目标
- **彻底废除**：生产环境硬禁用 `AUTH_DEV_TOKEN`（`dev-user-token:tenant`）、废除共享 HS256 `JWT_SECRET` 扁平令牌、废除全员共用的全局静态 `AGENT_GATEWAY_SANDBOX_KEY`（`agent-hub-sandboxes`）。
- **全面接入**：引入控制面提供的轻量 SDK（Rust `cp-auth-sdk` / TS `cp-auth-sdk-ts`），自动定时拉取 `GET {CP_INTERNAL_URL}/.well-known/jwks.json` 公钥验签，并接入 Redis `authz_epoch` 秒级撤权检查。

### 1.2 全量路由 RBAC 权限接管对照表

| `agent-platform` 路由 | 原来怎么鉴权 | 接管后强制要求的权限与范围校验 |
| :--- | :--- | :--- |
| `POST /api/sessions` | 仅查已登录 | 必须有目标项目的 `agent.session:write`，且校验 `agent_limits.max_concurrent_sandboxes` 与允许的 `schedulingPolicy` |
| `GET /api/sessions` / `GET /api/sessions/{id}` | 仅查同租户 | 必须有 `agent.session:read`；**普通成员仅返回自己有权限的项目会话**（不再一把返回全租户） |
| `POST /api/sessions/{id}/pause\|resume` | 仅查同租户 | 必须有该会话所属项目的 `agent.session:write`（非项目负责人不可操作他人独占会话） |
| `DELETE /api/sessions/{id}` | 仅查同租户 | 必须有该项目的 `agent.session:delete`（或本人创建的会话 + `agent.session:write`） |
| `ANY /sessions/{id}` / `/{*rest}`（Mux WS 代理） | 仅查同租户 | 必须有 `agent.session:write`；**若收到控制面撤权事件，服务端主动断开对应 WebSocket 隧道** |
| `GET /api/workspaces` | 仅查同租户 | 按用户有权访问的 `project_id` 列表过滤，要求 `agent.workspace:read` |
| `POST /api/sessions/{id}/snapshot` | 仅查同租户 | 要求 `agent.workspace:snapshot` |
| `GET /api/sessions/{id}/events` | 仅查同租户 | 要求 `agent.session:read` |
| `GET/PUT /api/profile` | 按 `tenant_id` 主键存 | **关键修正**：`user_profiles` 键从 `tenant_id` 升级为 `(tenant_id, principal_id)`，要求 `agent.profile:manage_self` |
| `GET /api/ops/overview` / `/api/metrics/summary` / `/api/scheduler/status` | 租户内任意人可读 | 强制要求 **`agent.ops:read`**（仅管理员/审计员/运维角色可见） |
| `/api/llm/providers*` / `POST /api/llm/sync-sandboxes` | 租户内任意人可改 | 强制要求 **`agent.llm_config:manage`**（L2 高危；后续推荐完全迁移到 Bifrost 管理面） |
| `POST /internal/events` / `/internal/workspaces/*` | 旧 `SANDBOX_JWT` | 升级验签新版 Ed25519 `cp.sandbox` 令牌，强制锁定 `sandbox_id` 与 `project_id` |
| `POST /internal/auth/revoke` *(新增)* | 无 | 仅接受控制面 `X-Service-Key` 调用：写本地 Redis 撤权时间戳，并支持 `terminate_active_sandboxes: true` 自动暂停被冻结员工的沙箱 |

### 1.3 沙箱启动时的“三件套”动态申领流程（告别全局超级 Key）

修改 `hub-server/src/sandbox/lifecycle.rs`（及 TS 版 `kruise-e2b-client.ts`）的 `build_sandbox_env`：
不再自己本地签发 HS256 `SANDBOX_JWT`、也不再塞入全局 `AGENT_GATEWAY_SANDBOX_KEY`，而是以 Trusted 模式调用控制面：

```http
POST {CP_INTERNAL_URL}/internal/v1/tokens/mint-sandbox-bundle
X-Service-Key: <cp_internal_secret>
Content-Type: application/json

{
  "tenant_id": "t_acme",
  "project_id": "proj_payments",
  "owner_principal_id": "u_zhangsan",
  "session_id": "sess_01J...",
  "sandbox_id": "sb_01J...",
  "group_id": "grp_01J...",
  "mounted_projects": ["proj_payments"],
  "ttl_seconds": 21600
}
```

控制面执行**「Agent 权限衰减交集」**后，一次性返回沙箱运行所需的全部最小权限凭证：
```json
{
  "sandbox_jwt": "<Ed25519 JWT, typ=cp.sandbox, 含 owner_id/project_id/衰减权限/authz_epoch>",
  "memory_token": "<Ed25519 JWT, typ=cp.cap.memory, 锁定 workspace=proj_payments 与三域读写权>",
  "filebase_token": "<Ed25519 JWT, typ=cp.cap.filebase, allowed_projects=[proj_payments], caps=[...], dlp={...}>",
  "bifrost_virtual_key": "sk-bf-xxxx...（张三在支付项目的隔离 VK，严禁跨项目与超预算）",
  "expires_at": "2026-12-22T22:00:00Z"
}
```
- 沙箱唤醒（`ensure_running`）或凭证即将过期（剩余 < 30 分钟）时，`hub-server` 自动复调此接口无感续签并刷新 `/run/dsh/session.env`（绝不写入 `/workspace`，避免快照泄漏）。

### 1.4 最小代码改造点清单
1. **`hub-server/src/auth/jwt.rs`**（与 TS `apps/hub/src/auth/jwt.ts`）：替换为 `cp-auth-sdk` 的 JWKS 验签器；`AuthenticatedUser` 扩展为 `AuthContext { principal_id, tenant_id, authz_epoch, perms, project_perms, is_platform_admin }`；生产模式禁止加载 `AUTH_DEV_TOKEN`。
2. **`hub-server/src/routes/mod.rs` 及各路由文件**：用声明式中间件/提取器 `RequirePerm("agent.ops:read")` 替代裸 `authenticate_headers()`。
3. **`hub-server/migrations/`**：新增增量迁移 `0004_principal_ownership.sql`——给 `sessions`、`sandboxes` 补 `owner_principal_id TEXT` 字段，将 `user_profiles` 主键升级为 `(tenant_id, principal_id)`。

---

## 2. 服务二：`filebase` 接管契约（100% 兑现纯引擎对称边界）

> 核对基准：`filebase` 文档 `docs/02-data-model-rbac-audit.md` 与 `docs/03-integrations.md`。

`filebase` 的设计天然就是为我们的控制面量身定做的——它已经砍掉了用户/角色表，只需要控制面严格兑现 **4 项接口约定**：

### 2.1 权限码 → Filebase 7 项原子 `caps` 与 `dlp` 精确映射
当 DSH 浏览器打开项目资料库、准备开启 Collabora 在线编辑、或沙箱挂载项目时，前端/后端向控制面调用 `POST /api/v1/tokens/filebase`（或上述 `mint-sandbox-bundle`），控制面把 RBAC 裁决结果精确翻译为 `filebase` 能看懂的 Capability JWT：

```json
{
  "iss": "control-plane",
  "aud": "filebase",
  "typ": "cp.cap.filebase",
  "jti": "tok_01J...",
  "tenant_id": "t_acme",
  "actor_id": "u_zhangsan",
  "actor_display_name": "张三",
  "actor_type": "human",
  "authz_epoch": 12,
  "dsh_session_id": "sess_abc123",
  "allowed_projects": ["proj_payments"],
  "caps": ["read", "preview", "upload", "wopi_write", "agent_write"],
  "dlp": {
    "allow_download": false,
    "allow_print": false,
    "allow_copy": false,
    "watermark": "张三 (zhangsan@acme.com) | 2026-12-22"
  },
  "iat": 1766372400,
  "exp": 1766374200
}
```

- **算法升级说明**：`filebase` 文档中明确支持 `Ed25519` 验签，直接复用控制面的 `/.well-known/jwks.json` 即可，无需在两侧手工同步共享密钥。
- **DLP 双重保险**：就算张三角色里有 `filebase.artifact:download`，只要项目默认策略或个人策略里设了 `dlp.allow_download = false`，控制面在签票时**自动同时把 `"download"` 从 `caps` 里剔除**，并且显式下发 `"dlp.allow_download": false`，两重锁死绝不漏下载。

### 2.2 控制面 → `filebase` 内网 Trusted 管理调用
当管理员在控制面里**新建/更新/归档项目**或**修改项目默认 DLP**时，控制面后台 Worker 以模式 A（Trusted 头）调用 `filebase-server`（幂等 upsert；`archived: true` 表示归档）：
```http
POST {FILEBASE_URL}/api/v1/projects
X-Service-Key: <filebase_service_key>
X-Tenant-Id: t_acme
X-Actor-Id: u_limin
X-Actor-Type: system
Content-Type: application/json

{
  "id": "proj_payments",
  "name": "支付重构项目",
  "description": "Core payments workspace",
  "dlp_defaults": {
    "allow_download": false,
    "allow_print": false,
    "allow_copy": false,
    "watermark_template": "{{display_name}} | {{date}}"
  },
  "archived": false
}
```
> 这样 `filebase` 的 `projects.id` 与控制面的 `projects.id` **100% 是同一个 UUID**，零映射漂移！（项目未配置默认策略时 `dlp_defaults` 为 `{}`；`sync_to_openviking_default` 由 `filebase` 侧自行保留缺省值。）

### 2.3 秒级撤权与审计汇聚
- **秒级撤权**：当张三被移出「支付项目」、被加 `deny` 规则、被冻结账号或关联策略模板更新时，控制面 Outbox Worker 在 < 500ms 内调用 `filebase` 既定的吊销接口：
  ```http
  POST {FILEBASE_URL}/internal/tokens/revoke
  X-Service-Key: <filebase_service_key>
  { "tenant_id": "t_acme", "actor_id": "u_zhangsan", "project_id": "proj_payments", "revoke_before": 1766373000 }
  ```
  `filebase` 写入 Redis 后，张三浏览器里已打开的预览/上传、沙箱 `/mcp` 请求以及 Collabora WOPI 保存立即在 **< 1 秒内返回 `401`**，同时 `filebase` Outbox 触发清理 OpenViking 防越权召回。
- **审计回流**：`filebase-worker` 按 `forwarded_at IS NULL` 批量推送至控制面 `POST /internal/v1/audit/ingest`，统一落盘到控制面的月分区 `audit_events` 表供管理员按人/按项目一站式追溯。

---

## 3. 服务三：`mem0`（`viking-bridge` / OpenViking）接管契约

> 核对基准：`mem0`（`viking-bridge`）文档 `docs/openviking-adapter-design.md` 与 `agent-hub-shared-memory-design.md`。

### 3.1 彻底替代粗糙的 `role == "admin"` 与 `ALLOW_TEAM_DIRECT_WRITE`
`viking-bridge` 已设计好 `AUTH_MODE=gateway` 模式。由控制面全面接管后，`viking-bridge` 彻底移除本地独立 `ADMIN_TOKEN`、全局 `ALLOW_TEAM_DIRECT_WRITE` 开关和扁平 `role == "admin"` 硬编码，改为统一支持：
1. **Ed25519 Capability JWT（`typ = "cp.cap.memory"`）**：供云端沙箱、本地 DSH（含 `/internal/memory/compat/mem0/*` 零改垫片）与管理台 SPA 直连调用；
2. **Trusted Gateway 模式（`X-Service-Key` + `X-Tenant-Id` / `X-Actor-Id` / `X-Workspace-Id` / `X-Memory-Perms`）**：供控制面内网管理调用与项目初始化 Seed。

### 3.2 Memory Capability JWT 载荷规范
```json
{
  "iss": "control-plane",
  "aud": "mem0",
  "typ": "cp.cap.memory",
  "jti": "tok_mem_01J...",
  "tenant_id": "t_acme",
  "actor_id": "u_zhangsan",
  "actor_type": "agent_runtime",
  "workspace_id": "proj_payments",
  "session_id": "sess_01J...",
  "authz_epoch": 12,
  "scope_rights": {
    "personal": ["read", "write", "delete"],
    "workspace": ["read", "write"],
    "team": ["read", "propose"]
  },
  "admin_perms": [],
  "iat": 1766372400,
  "exp": 1766374200
}
```

### 3.3 `viking-bridge` 路由与控制面权限精确映射

| 路由分组 | 具体路由 | 验签与权限裁决规则 |
| :--- | :--- | :--- |
| **沙箱数据面** | `POST /internal/memory/search`、`GET /internal/memory/memories` | 仅查询 `scope_rights.<scope>` 包含 `"read"` 的作用域；**忽略请求体里伪造的任意 `tenant_id/user_id/workspace_id`** |
| **沙箱写入/删除** | `POST /internal/memory/remember`、`DELETE /internal/memory/memories/{*id}` | 校验目标域具备 `"write"` / `"delete"`；`scope="team"` 且无 `team:write` 时强制 `403` 并引导走提案接口 |
| **团队提案提交** | `POST /internal/memory/proposals` | 校验 `scope_rights.team` 包含 `"propose"`（即拥有 `memory.team:propose`） |
| **DSH 零改兼容层** | `/internal/memory/compat/mem0/*` | `X-API-Key` 或 `Authorization: Bearer` 直接传 `cp.cap.memory` JWT，底层走完全相同的 `scope_rights` 校验，**`dsh-mnemon-provider-mem0` 零行代码改动** |
| **记忆管理台（5 页）** | `GET /api/memory/{overview,jobs}`、`POST /api/memory/search-debug` | 要求 `memory.ops:debug`（租户管理员/审计员/项目负责人） |
| **记忆管理台（写/审）** | `POST /api/memory/proposals/{id}/approve\|reject` | 强制要求 **`memory.proposal:review`**（普通开发与沙箱永不可自审） |
| **冷启动 Seed** | `POST /api/memory/seed`、`POST /internal/memory/seed` | 强制要求 **`memory.seed:execute`** |
| **秒级撤权端点** *(新增)* | `POST /internal/auth/revoke` | 接收控制面 Trusted 通知写 Redis 撤权表，与 `filebase` 保持完全对称 |

> **关键协同：Mem0 自身调用 Bifrost 也纳入控制面管辖**
> `mem0`（OpenViking / PowerMem）做后台记忆抽取时调用本机 Bifrost。我们在控制面建一个标准服务账号 **`svc-memory-engine`**（绑定 `service_memory_engine` 角色与专用预算模板），由控制面为其自动同步维护专用 Virtual Key，替代现网手工建的 `mem0-test` VK，实现成本独立核算与可轮换审计！

---

## 4. 服务四：本机 `bifrost`（Maxim Bifrost OSS `v2.9.1`）双平面全接管契约

> 核对基准：`agent-gateway`（`bifrost-http v2.9.1` + Caddy 4 端口隔离）与 SQLite `config.db` 实测表结构 + Maxim Bifrost 官方 Governance API 文档。

这是整个方案**含金量最高**的一块：因为 **Bifrost 开源版没有用户和 RBAC**（那是商业 Enterprise 版付费功能），所以我们用 **「管理面收口代理 + 数据面治理对象自动编排」** 两招，在 100% 纯开源零商业授权的前提下，做出比商业版更贴合你 4 套系统的统一 RBAC 接管！

### 4.1 平面 A：管理面（`:15000`）完全收口与 RBAC 分权代理

**以前的风险**：Caddy `:15000` 对内网/Tailscale 开放，登录靠单一超级管理员账密；给任何人看日志或配个 MCP，就等于把整个 Bifrost 最高权限交了出去，而且没有操作前后 Diff 审计。

**接管改造 3 步走**：
1. **网络层锁死 `:15000`**：修改 `<agent-gateway>/config/Caddyfile` 的 `:15000` 区块，增加 `bind 127.0.0.1`（或限定仅接收 `control-plane` 内网 IP / mTLS），**彻底切断任何浏览器或局域网主机直连 Bifrost 原生管理端口**。
2. **控制面建立 RBAC 代理与统一管理页面**：
   - 控制面前端直接内嵌符合 `design-spec` 风格的「模型网关治理」模块（上游供应商与 Key、MCP 服务器与 OAuth 审核、路由规则、虚拟密钥与预算、调用日志与成本大盘）；
   - 后端 `/api/v1/bifrost-admin/*` 按请求路径与 HTTP 方法做**精确 RBAC 路由门禁**，验签通过后由控制面服务端自动注入 Bifrost 管理员凭证（AES-256-GCM 托管在控制面环境变量/密库中）转发到 `http://127.0.0.1:15000/api/*`：

| Bifrost 原生管理路由 | 控制面拦截所需权限 | 额外防越界保护 |
| :--- | :--- | :--- |
| `GET /api/providers*` / `POST\|PUT\|DELETE /api/providers*` | `bifrost.provider:read` / `bifrost.provider:manage`（Platform） | 写操作记录脱敏 Before/After Diff 审计；L2 高危需前端 Type-to-Confirm |
| `GET /api/mcp*` / `POST\|PUT\|DELETE /api/mcp*` | `bifrost.mcp_server:read` / `bifrost.mcp_server:manage`（Platform） | 新增 `per_user_oauth` MCP 时自动进入 `pending_verification` 审核流 |
| `GET\|POST\|PUT\|DELETE /api/routing-rules*` / `model-configs*` | `bifrost.routing:manage`（Platform） | 写操作记录 Diff 审计 |
| `GET /api/logs*` / `stats*` | `bifrost.logs:read` | **租户级行过滤**：非平台超管调用时，控制面强制拼接过滤条件，仅返回本租户 `customer_id` / `team_id` 下虚拟密钥的日志！ |
| `POST\|PUT\|DELETE /api/governance/{customers,teams,virtual-keys}*` | **禁止人工手改受控对象！** | 标有 `metadata.managed_by = "control-plane"` 的治理对象只允许通过控制面 RBAC 编排器修改，防止破坏同步真源 |

### 4.2 平面 B：数据面（`:8088`）自动化治理编排与隔离 Virtual Key

#### 1) 控制面实体 → Bifrost OSS Governance 1:1 映射模型
利用 Bifrost OSS `v2.9.1` 已验证支持的原生治理接口（`/api/governance/customers`、`/api/governance/teams`、`/api/governance/virtual-keys`）：

```text
Control Plane                              Bifrost OSS v2.9.1 (127.0.0.1:15000/api/governance/*)
─────────────────────────────────          ─────────────────────────────────────────────────────
Tenant (甲公司)                    ───►    Customer: "cp_tenant_<tenant_id>"
  └─ 月度总预算 / 租户级限流                  (budget + rate_limit)

Project (支付重构项目)             ───►    Team: "cp_proj_<project_id>" (挂在 Customer 下)
  └─ 项目月度预算 / 项目限流                  (customer_id + budget + rate_limit)

User × Project (张三 @ 支付项目)   ───►    Virtual Key (vk_user_project, 挂在 Team 下)
  └─ 角色+策略模板算出的有效策略              ├─ provider_configs: 仅放行允许的模型与上游 Key
                                             ├─ mcp_configs: 精确到工具级的 MCP 白名单
                                             ├─ budgets & rate_limit: 个人项目限额
                                             └─ is_active: 冻结/移出项目立即变 false！

User 个人 CLI (张三本机 dsh/Codex) ───►    Virtual Key (vk_user_cli, 挂在 Customer 或默认 Team 下)
  └─ 用户自服务可一键查看用量与轮换           └─ 同上受控；支持每用户 per_user_oauth MCP 独立授权

Service Account (如 mem0 抽取引擎) ───►    Virtual Key (vk_service)
  └─ 与人类推理彻底分账                       └─ 仅放行指定抽取模型，禁调无关 MCP
```

> **为什么把沙箱 VK 和本机 CLI VK 分开？**
> 1. **防泄露半径最小化**：万一沙箱里跑了第三方不受信任脚本导致环境变量里的 VK 泄露，你只需一键吊销/轮换该沙箱的 `vk_user_project`，完全不影响张三本机日常用的 `vk_user_cli`；
> 2. **成本清晰归属项目**：`vk_user_project` 挂在项目对应的 Bifrost `Team` 下，月底财务一眼就能看出「支付重构项目」花了多少钱、「客服 AI 项目」花了多少钱；
> 3. **天然支持 Per-User OAuth MCP**：对于本机 Bifrost 已接入的 `Notion`、`Vercel`、`Cloudflare` 等 OAuth MCP，每个员工持有独立 VK（`x-bf-vk` / `Authorization: Bearer <vk>`），Bifrost 会自动按 VK 隔离 `mcp_oauth_tokens`，彻底杜绝“张三授权的 Notion 被李四的沙箱蹭用”！

#### 2) 同步调用样例（控制面 Worker → 本机 Bifrost）
当张三加入「支付项目」且命中「普通开发策略模板」时，控制面 Worker 自动计算策略哈希 `desired_policy_hash`，并调用：

```http
POST http://127.0.0.1:15000/api/governance/virtual-keys
Authorization: Basic <base64(admin:pass)>
Content-Type: application/json

{
  "name": "cp:u_zhangsan:proj_payments",
  "description": "Managed by control-plane | 张三 @ 支付重构项目",
  "team_id": "<bifrost_team_id_for_proj_payments>",
  "is_active": true,
  "provider_configs": [
    {
      "provider": "deepseek",
      "weight": 1.0,
      "allowed_models": ["deepseek-v4-flash", "deepseek-v4"],
      "key_ids": ["*"]
    },
    {
      "provider": "anthropic",
      "weight": 1.0,
      "allowed_models": ["claude-sonnet-4-6"],
      "key_ids": ["*"]
    }
  ],
  "mcp_configs": [
    { "mcp_client_name": "context7", "tools_to_execute": ["*"] },
    { "mcp_client_name": "Notion", "tools_to_execute": ["notion-search", "notion-fetch"] },
    { "mcp_client_name": "mac_host_monitor", "tools_to_execute": [] }
  ],
  "budgets": [
    { "max_limit": 50.0, "reset_duration": "1M" }
  ],
  "rate_limit": {
    "request_max_limit": 60,
    "request_reset_duration": "1m",
    "token_max_limit": 200000,
    "token_reset_duration": "1h"
  }
}
```
- 创建成功后，控制面立即将返回的 `vk.value` 用 **AES-256-GCM 密文**存入 `bifrost_bindings.bifrost_vk_value_enc`，并记录 `applied_policy_hash = desired_policy_hash`、`sync_status = 'synced'`。
- **零停机轮换**：当定期轮换（如每 90 天）或用户手动点击「轮换钥匙」时，利用 Bifrost `v2.9.1` 原生 `vk_rotation_cooldown_ns` + `previous_value` 冷却窗口（如 10 分钟），旧沙箱平滑过渡不报错，窗口到期旧 Key 自动失效。
- **5 分钟漂移自愈（Reconciler）**：`cp-worker` 每 5 分钟比对 `bifrost_bindings` 与 Bifrost 实际状态：若发现本机重启丢同步、或有人意外通过 SQLite 改了配置，立刻标 `drift` 并强制覆写回控制面目标策略，同时发告警审计。

#### 3) 现网本机 Bifrost 存量 4 把 VK & 5 个 MCP Client 纳管对照表

我们在本机 `config.db` 实测到的全部存量对象，**无需推倒重来，全部平滑收编**：

| 现网对象 | 类型 | 当前状态 | 接管后的去向（零中断平滑过渡） |
| :--- | :---: | :--- | :--- |
| `agent-hub-sandboxes` | VK | 全局共用、`allow_all_providers=1` | **过渡期保留只读兜底** → `agent-platform` 切到动态申领隔离 `vk_user_project` 验证稳定后，**置 `is_active=false` 退役** |
| `personal-external-cli` | VK | 个人外部 CLI 使用 | 收编为平台超管账号的 `vk_user_cli`（通过控制面托管并保留原值免改本地配置，随时可一键轮换） |
| `mem0-test` | VK | 测试 mem0 记忆抽取 | 替换为受控服务账号 `svc-memory-engine` 的 `vk_service`（仅放行记忆抽取模型、独立核算成本） |
| `macmini-monitor-probe` | VK | Caddy `:15021/healthz/models` 探活 | 收编为只读服务账号 `svc-host-monitor` 的 `vk_service`（仅允许 `/v1/models` 极低限流，禁止大额推理） |
| `context7` | MCP | `http`, `auth=none` | 默认加入「开发成员」策略模板（`tools: ["*"]`） |
| `mac_host_monitor` | MCP | `stdio`, `auth=none`（本机敏感运维！） | **高危收口！默认仅授权 `platform_super_admin` / 运维角色**，普通项目开发与沙箱 `tools: []` 彻底禁调 |
| `Notion` / `Vercel` / `Cloudflare` | MCP | `http`, `auth=oauth` | 按角色策略模板精细控制（如研发仅放行 `Notion` 读工具；生产 `Cloudflare`/`Vercel` 变更工具仅放行项目负责人/运维，且走个人独立 VK 隔离 OAuth） |

---

## 5. 附录：控制面核心 HTTP API 契约总览

| 分组 | 核心接口 | 鉴权方式 | 用途 |
| :--- | :--- | :--- | :--- |
| **公钥与发现** | `GET /.well-known/jwks.json`<br>`GET /.well-known/openid-configuration` | 公开只读 | 供所有下辖服务拉取 Ed25519 公钥本地验签 |
| **认证（AuthN）** | `POST /api/v1/auth/login` · `POST /api/v1/auth/mfa/verify`<br>`GET /api/v1/auth/sso/{slug}/start\|callback`<br>`POST /api/v1/auth/refresh` · `POST /api/v1/auth/logout` | 公开 / Session Cookie | 本地账密 + MFA、企业 OIDC/OAuth2/LDAP 联合登录与 Refresh 轮换 |
| **令牌换取与自服务** | `POST /api/v1/tokens/filebase` · `POST /api/v1/tokens/memory`<br>`GET\|POST\|DELETE /api/v1/me/pats`<br>`GET /api/v1/me/bifrost-vk` · `POST /api/v1/me/bifrost-vk/rotate` | `cp.access` JWT / PAT | 为浏览器/CLI 换取下辖服务短效能力门票、管理个人 PAT 与 CLI Virtual Key |
| **组织与 RBAC 管理** | `/api/v1/tenants*` · `/api/v1/projects*`<br>`/api/v1/principals*` · `/api/v1/roles*` · `/api/v1/role-bindings*`<br>`/api/v1/policy-profiles*` · `POST /api/v1/rbac/simulate` | `cp.access` JWT + `cp.*` 权限 | 租户/项目/用户/角色/策略全生命周期管理 + **权限模拟检查器** |
| **Bifrost 管理代理** | `/api/v1/bifrost-admin/*` · `POST /api/v1/bifrost/reconcile` | `cp.access` JWT + `bifrost.*` 权限 | 收口 `:15000` 的 RBAC 分权代理 + 手动触发立即漂移对账 |
| **内网服务间接口** | `POST /internal/v1/tokens/mint-sandbox-bundle`<br>`POST /internal/v1/audit/ingest`<br>`GET /internal/v1/authz-epoch/{principal_id}` | `X-Service-Key` + 内网/mTLS | 仅限 4 个下辖服务后端调用（签沙箱三件套、上报审计、兜底查版本号） |
