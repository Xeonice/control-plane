# 基准用户控制面（`control-plane`）跨项目交接与分发总纲（v1.1 冻结契约 · 已全量落地）

> **v1.1 升级说明（2026-12-25）**：本契约已与 `agent-hub`、`filebase`、`mem0 (viking-bridge)` 及本机 `bifrost (agent-gateway)` 完成逐项对账并**在 `control-plane` 代码库中 100% 落地实现**，核心升级包含：
> - **共识 A（两层出站网关 + Zero-Secret Phase 2）**：沙箱专用 `memory_token` / `filebase_token` TTL 对齐 `cp.sandbox`（6 小时 `21600s`），并已落地 Caddy `forward_auth` 无状态解析接口 `GET /internal/v1/egress/resolve`；
> - **共识 B（LLM / MCP 双 VK 解耦 + `per_user_oauth`）**：新增 `vk_user_mcp` 个人跨沙箱 MCP 主 VK，`mint-sandbox-bundle` 同时下发 `bifrost_virtual_key`（LLM 项目预算）与 `bifrost_mcp_virtual_key`（个人 MCP OAuth 免重复授权）；
> - **共识 C（共享轻量 Redis 撤权）**：控制面与 `cp-auth-sdk` 统一写入/读取 `revoke:jti:{jti}`、`revoke:actor:{tenant}:{actor}`、`revoke:proj:{tenant}:{actor}:{proj}`；
> - **共识 D（唯一基线收口）**：收敛为唯一 Rust 后端生态（`agent-hub` / `filebase` / `viking-bridge`），移除废弃 TS `agent-platform/apps/hub` 与下线权限 `agent.llm_config:manage`；
> - **协议修齐**：全部内部接口统一挂载 `/internal/v1/*`（`mint-sandbox-bundle`、`audit/ingest`、`revocations`、`egress/resolve`），默认端口 `:8400`，支持 `CP_SERVICE_KEYS` 按服务隔离密钥，Bifrost 管理端改走 `POST /api/session/login` + `/health` 探活，前端登录页支持 `/login?redirect=` 下游控制台 `#cp_token=` 回跳。

---

## 第一部分：全局冻结契约（所有下辖服务 100% 共同遵守）

### 1.1 一句话红线（边界共识）
1. **`control-plane` 是唯一身份与 RBAC 真源**：所有下辖服务**禁止新建或维护** `users`、`roles`、`permissions`、`user_passwords` 表。
2. **统一三层 ID 同号**：全网共用同一套 UUID 字符串——`tenant_id`（租户/公司）、`project_id`（项目空间，在 `agent-platform` 即 `workspace_id`，在 `mem0` 即 `workspace` 域，在 `bifrost` 即 `Team`）、`principal_id`（人类用户或服务账号）。
3. **非对称公钥验签（告别共享 HS256 密钥）**：控制面独占 **Ed25519（`EdDSA`）** 私钥签票，所有下辖服务仅拉取 `GET {CP_INTERNAL_URL}/.well-known/jwks.json` 公钥本地 **0.1ms 验签**；单点被攻破也无法伪造全网令牌。
4. **并行开发互不阻塞**：控制面提供轻量公共 Rust 包 **`crates/cp-auth-sdk`**（支持 `CP_AUTH_MODE=standalone|dual|jwks` 与共享 Redis 撤权键 `revoke:jti:*` / `revoke:actor:*` / `revoke:proj:*`），各下游无需 4 个服务同日停机即可按 `dual → jwks` 零停机切换。

---

### 1.2 统一环境变量命名规范（四端命名完全对齐）

| 环境变量 | 说明 | Mac mini 本机参考值 |
| :--- | :--- | :--- |
| `CP_INTERNAL_URL` | 控制面内网根地址 | Docker 网桥 `http://control-plane:8400`；Colima k3s `http://192.168.5.2:8400` |
| `CP_JWKS_URL` | Ed25519 公钥发现地址（默认 `${CP_INTERNAL_URL}/.well-known/jwks.json`） | `http://192.168.5.2:8400/.well-known/jwks.json` |
| `CP_SERVICE_KEY` | 本服务与控制面内网双向互信密钥（每服务独立签发） | 32+ 字节随机密钥（从 Secret/env 注入） |
| `CP_AUTH_MODE` | 鉴权运行模式：`jwks`（生产）/ `dual`（灰度兼容旧票）/ `standalone`（仅本地单测） | 灰度期 `dual`，切主后锁定 `jwks` |
| `CP_AUDIT_INGEST_URL` | 审计事件异步回流地址（可选） | `${CP_INTERNAL_URL}/internal/v1/audit/ingest` |

---

### 1.3 统一 JWT 公共字段与 4 类令牌分工

所有控制面签发的 JWT 均携带 Header `{"alg": "EdDSA", "typ": "JWT", "kid": "cp-ed25519-..."}` 及以下公共载荷：

| 字段 | 类型 | 必选 | 含义 |
| :--- | :--- | :---: | :--- |
| `iss` | `string` | 是 | 固定 `"control-plane"` |
| `aud` | `string` | 是 | 严格校验目标服务：`"control-plane"` / `"agent-platform"` / `"filebase"` / `"mem0"` |
| `typ` | `string` | 是 | `"cp.access"` / `"cp.sandbox"` / `"cp.cap.filebase"` / `"cp.cap.memory"` |
| `jti` | `string` | 是 | 令牌唯一 ID（用于精确拉黑与审计关联） |
| `sub` | `string` | 是 | 真实主体 `principal_id`（人类用户或服务账号 UUID；**沙箱票也填主人 ID，不再填临时 `sandbox_id`**） |
| `actor_type` | `string` | 是 | `"human"` / `"service_account"` / `"agent_runtime"` |
| `tenant_id` | `string` | 是 | 顶层租户隔离边界（所有 SQL 强制带 `WHERE tenant_id = claims.tenant_id`） |
| `authz_epoch` | `int64` | 是 | 主体权限版本号（改权/冻结即递增） |
| `iat` / `exp` | `int64` | 是 | Unix 秒级签发时间与过期时间（`cp.access` 15m、人类短票 `cp.cap.*` 5m~15m、沙箱 `cp.sandbox` 及沙箱专用 `memory_token`/`filebase_token` 统一 6h `21600s`） |
| `agent_limits` | `object` | 否 | 仅 `cp.access` 携带：`{ max_concurrent_sandboxes, allowed_scheduling_policies }`，供 `agent-hub` 强校验并发沙箱上限与调度策略白名单 |

---

### 1.4 统一内网 Trusted 头、撤权与审计回流契约

1. **内网 Trusted 调用头（仅私网可用，对外反代入口必须无条件剥离外部自带的以下头！）**：
   ```http
   X-Service-Key: <对应服务的 CP_SERVICE_KEY>
   X-Tenant-Id: <tenant_uuid>
   X-Actor-Id: <principal_uuid>
   X-Session-Id: <optional_session_id>
   X-Request-Id: <trace_uuid>
   ```

2. **统一秒级撤权请求体**（控制面在冻结账号、移出项目、加显式 Deny 时 < 500ms 并发推送）：
   - 目标端点：`filebase` 保持既定 `POST /internal/tokens/revoke`；`agent-platform` 与 `mem0` 新增 `POST /internal/auth/revoke`（均仅限 `X-Service-Key` 内网可调）。
   ```json
   {
     "tenant_id": "t_acme",
     "actor_id": "u_zhangsan",
     "project_id": "proj_payments",
     "jti": null,
     "revoke_before": 1766373000,
     "pause_sandboxes": true,
     "reason": "principal_disabled"
   }
   ```
   - **处理规则（下游必守）**：
     - 若传 `jti`：Redis 写入 `revoke:jti:{jti} = 1`（TTL 覆盖原有效期）；
     - 若仅传 `actor_id`（`project_id == null`）：Redis 写入 `revoke:actor:{tenant_id}:{actor_id} = revoke_before`，所有 `iat < revoke_before` 的该用户旧票立刻返回 **`401 Unauthorized`**；
     - 若同时传 `actor_id + project_id`：Redis 写入 `revoke:proj:{tenant_id}:{actor_id}:{project_id} = revoke_before`，仅拦截该用户对目标项目的旧票。

3. **统一审计回流接口**（各下级 Worker 异步批量推送至控制面 `POST {CP_INTERNAL_URL}/internal/v1/audit/ingest`）：
   ```json
   {
     "source_service": "filebase",
     "events": [
       {
         "id": "evt_01J...",
         "occurred_at": "2026-12-22T09:15:00Z",
         "tenant_id": "t_acme",
         "project_id": "proj_payments",
         "actor_id": "u_zhangsan",
         "actor_kind": "human",
         "request_id": "req_01J...",
         "action": "artifact.download_denied_dlp",
         "resource_type": "artifact",
         "resource_id": "art_01J...",
         "outcome": "denied",
         "details": { "reason": "dlp.allow_download=false" }
       }
     ]
   }
   ```

4. **统一 HTTP 错误码约定**：
   - `401 Unauthorized`：缺票、签名无效、已过期、或命中 Redis 撤权黑名单（前端收到后自动尝试静默换票或跳回登录页）；
   - `403 Forbidden`：身份有效但缺少对应权限码、越界访问未授权 `project_id`、或触发 DLP 限制（响应 JSON 必须附 `required_perm` 供前端 Tooltip/403 页展示）；
   - `503 Service Unavailable`：控制面短暂不可用导致新签票/管理操作失败（严禁降级放行）。

---

## 第二部分：各项目独立分发任务卡（按虚线可直接剪发）

---

### ✂️ 分发卡 A：发给 `agent-hub`（Rust `hub-server` + React `hub-console` + `sandbox-image`）

> **目标仓库**：`agent-hub`（`hub-server` + `hub-console`；原早期 TS 原型 `agent-platform/apps/hub` 已按 v1.1 共识 D 废弃下线）
> **改造量评估**：中等（约 4~5 天，含灰度开关）｜**核心定位**：纯沙箱调度与终端代理引擎，彻底移交用户登录、RBAC 与沙箱钥匙签发权。

#### A.1 本项目消费的权限码与令牌结构
- **前端/CLI 用户请求**携带 `cp.access` JWT（`aud` 含 `"agent-platform"`），包含 `tenant_id`、`sub`、`authz_epoch`、`tenant_perms[]`、`project_perms: { "<project_id>": ["agent.session:read", ...] }` 与 `agent_limits: { max_concurrent_sandboxes, allowed_scheduling_policies }`。
- **路由权限强制映射表**（替换所有裸 `authenticate_headers()`）：
  - `POST /api/sessions` → `agent.session:write`（目标 `workspace_id`）+ 校验 `agent_limits.max_concurrent_sandboxes` 与调度策略白名单
  - `GET /api/sessions`、`GET /api/sessions/{id}`、`GET /api/sessions/{id}/events`、`GET /api/usage` → `agent.session:read`（**仅返回用户有权的 `project_id` 列表，严禁一把吐出全租户**）
  - `POST /api/sessions/{id}/pause|resume`、`ANY /sessions/{id}*`（Mux WS 代理）→ `agent.session:write` + **归属校验（`owner_principal_id == sub` 或具备 `agent.session:delete` 项目管理权）**
  - `DELETE /api/sessions/{id}` → `agent.session:delete`（或本人创建的会话 + `agent.session:write`）
  - `GET /api/workspaces` → `agent.workspace:read`（按有权 `project_id` 过滤）；`POST /internal/workspace/snapshot` → `agent.workspace:snapshot`
  - `GET/PUT /api/profile` → `agent.profile:manage_self`（按 `(tenant_id, principal_id)` 隔离）
  - `GET /api/ops/overview`、`GET /api/ops/telemetry`、`GET /api/metrics/summary`、`GET /api/scheduler/status`、`GET /api/llm/gateway` → **`agent.ops:read`**（普通研发不可访问）
  - 遗留 `/api/llm/providers*` 已按共识 D 废弃下线（`410 Gone`）

#### A.2 沙箱启动/唤醒必调控制面接口（彻底替换本地签票与全局静态 Bifrost Key）
调用控制面 `POST {CP_INTERNAL_URL}/internal/v1/tokens/mint-sandbox-bundle`（带 `X-Service-Key`）：
- **入参**：`{ tenant_id, project_id, owner_principal_id, session_id, sandbox_id, group_id, mounted_projects, ttl_seconds: 21600 }`
- **出参**：`{ sandbox_jwt, memory_token, filebase_token, bifrost_virtual_key, bifrost_mcp_virtual_key, expires_at }`
- **写入 `/run/dsh/session.env`（严禁写入 `/workspace`）**：
  - `SANDBOX_JWT` = `bundle.sandbox_jwt`（`sub` 为真实 `owner_principal_id`，6h TTL）
  - `AGENT_GATEWAY_API_KEY` = `bundle.bifrost_virtual_key`（LLM 项目隔离 VK，彻底废除全局静态 `AGENT_GATEWAY_SANDBOX_KEY`）
  - `AGENT_GATEWAY_MCP_API_KEY` = `bundle.bifrost_mcp_virtual_key`（个人跨沙箱 MCP 主 VK，保障 `per_user_oauth` 一次授权跨沙箱通用）
  - `DSH_SESSION_FILEBASE_TOKEN` = `bundle.filebase_token`（6h 衰减能力票）
  - `HUB_MEMORY_TOKEN` = `bundle.memory_token`（6h 衰减能力票）
  - Phase 2 切入 Zero-Secret 出站网关（`GET /internal/v1/egress/resolve`）后，沙箱内仅保留 `SANDBOX_JWT`。

#### A.3 本仓库精确改造 Checklist
- [ ] **鉴权层**（`hub-server/src/auth/`）：接入 Ed25519 JWKS 验签与共享 Redis 撤权（`revoke:jti:*` / `revoke:actor:{tenant}:{actor}` / `revoke:proj:{tenant}:{actor}:{proj}`）；灰度期支持 `CP_AUTH_MODE=dual`，切主后锁定 `jwks`。
- [ ] **路由层**（`hub-server/src/routes/*.rs`）：按 A.1 全量加权限与项目范围过滤；`mux_proxy.rs` 维护内存 `ActiveWsRegistry` 记录 `(principal_id, project_id) -> WS CancelHandle`。
- [ ] **沙箱生命周期**（`sandbox/scheduler.rs` & `sandbox/lifecycle.rs`）：`create_session` 与 `ensure_running` 唤醒逻辑均改调 `/internal/v1/tokens/mint-sandbox-bundle`，刷新 `/run/dsh/session.env`。
- [ ] **沙箱镜像**（`sandbox-image/entrypoint.sh`）：`memory.patch.yml` 优先取 `HUB_MEMORY_TOKEN`（回退 `SANDBOX_JWT`）；透传 `DSH_SESSION_FILEBASE_TOKEN` 与双 VK。
- [ ] **数据库增量迁移**：引入版本化迁移 runner 后执行 `0004_principal_ownership.sql`（给 `sessions`、`sandboxes` 增加 `owner_principal_id`；`user_profiles` 主键升级为 `(tenant_id, principal_id)`）。
- [ ] **秒级撤权端点**：实现 `POST /internal/auth/revoke`（写共享 Redis 黑名单 + 断开 `ActiveWsRegistry` 对应 WS + 当 `pause_sandboxes=true` 时异步暂停匹配活跃沙箱）。
- [ ] **前端 `hub-console`**：移除手填 Token 框，未登录跳转控制面 `/login?redirect=` 并消费 `#cp_token=` 回跳凭据，按权限隐藏运维菜单。
- [ ] **严禁改动**：OpenKruise WarmPool、`busy_fork` 调度核心、S3 工作区快照、`TrafficPolicy`、Prometheus/Grafana 面板。

#### A.4 验收标准（DoD）
1. 普通 `project_member` 调 `GET /api/ops/overview` 或尝试连接他人未授权会话的 `/sessions/{id}` 必返 **`403`**。
2. 新建沙箱内检查 `/run/dsh/session.env`：`AGENT_GATEWAY_API_KEY` 为控制面下发的隔离 VK（非旧全局 Key），`SANDBOX_JWT` 的 `sub` 为真实用户 ID。
3. 控制面调用 `POST /internal/auth/revoke`（`pause_sandboxes=true`）后，**< 1 秒内**在线 WebSocket 断开、旧 Token 请求全返 **`401`**、活跃沙箱进入 `paused` 状态。

---

### ✂️ 分发卡 B：发给 `filebase`（Rust 纯引擎产物与资料空间）

> **目标仓库**：`filebase`
> **改造量评估**：极小（0 历史包袱，按原定稿 + 以下 4 项冻结细节直接开发）｜**核心定位**：纯粹文件与产物 SSOT，零用户/角色表。

#### B.1 冻结的 Capability JWT 结构（`aud: "filebase"`, `typ: "cp.cap.filebase"`）
```json
{
  "iss": "control-plane",
  "aud": "filebase",
  "typ": "cp.cap.filebase",
  "jti": "tok_01J...",
  "sub": "u_zhangsan",
  "actor_id": "u_zhangsan",
  "actor_display_name": "张三",
  "actor_type": "human",
  "tenant_id": "t_acme",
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
> **说明**：`actor_id` 与 `sub` 同值（兼容 filebase 既定文档字段名）；当 DLP 禁止下载时，控制面保证同时将 `"download"` 从 `caps` 移除且置 `dlp.allow_download = false`，`filebase` 两侧均须硬校验。

#### B.2 本仓库精确实现 Checklist
- [ ] **验签组件**（`crates/filebase-core`）：支持 Ed25519 JWKS 公钥验签（可引入 `cp-auth-sdk` 或原生等价实现并接入 Consensus C 共享 Redis 撤权），不再手工维护对称验签密钥。
- [ ] **内网项目同步口**（仅模式 A `X-Service-Key` 内网可调）：
  - `POST /api/v1/projects`（控制面当前固定调用路径；`filebase` 可同时提供 `POST /internal/projects` / `PATCH /internal/projects/{id}` 别名）：接收 `{ id, name, description, dlp_defaults, archived }`，以控制面传入的 `id` 作为 `projects.id` 幂等落库（同 UUID 对齐；`archived: true` 同步归档；省略 `sync_to_openviking_default` 时保留 `filebase` 既有/缺省值）。
- [ ] **兑现撤权端点**：实现 `POST /internal/tokens/revoke`，按第一部分 1.4 规范支持 `jti` / `actor_id` / `actor_id + project_id` / `min_authz_epoch` 写入本地 Redis，并写 Outbox 触发清理 OpenViking 越权索引。
- [ ] **兑现审计回流**：`filebase-worker` 按 `audit_events.forwarded_at IS NULL` 批量上报至 `CP_AUDIT_INGEST_URL`（格式见 1.4）。
- [ ] **反代安全铁律**：单机 Caddy/Nginx 对外 443 入口强制剥离外部自带的 `X-Service-Key`、`X-Tenant-Id`、`X-Actor-Id` 头。
- [ ] **严禁改动**：9 张核心 PG 表结构（绝不加用户/角色表）、RustFS S3 直传路径、Collabora WOPI 锁状态机、GPU 串行解析。

#### B.3 验收标准（DoD）
1. 携带 `allowed_projects: ["proj_A"]` 的有效 Ed25519 票访问 `proj_B` 文件，REST 与 `/mcp` 均必返 **`403`** 并写 `audit_events`。
2. 控制面调用 `POST /internal/tokens/revoke` 后 **< 1 秒内**，旧门票的直传、Collabora WOPI 保存与 `/mcp` 调用全部返回 **`401`**。
3. 在控制面新建项目后，`filebase` 库内出现完全一致的 `projects.id` UUID；触发 DLP 拦截下载后，5 秒内可在控制面审计表查到回流记录。

---

### ✂️ 分发卡 C：发给 `mem0`（`viking-bridge` + OpenViking / PowerMem）

> **目标仓库**：`mem0`（`viking-bridge`）
> **改造量评估**：小（约 1~2 天，在抽离 `viking-bridge` 时一步到位）｜**核心定位**：纯三域共享记忆引擎适配层，OpenViking 本体与沙箱插件零改动。

#### C.1 冻结的 Memory Capability JWT 结构（`aud: "mem0"`, `typ: "cp.cap.memory"`）
```json
{
  "iss": "control-plane",
  "aud": "mem0",
  "typ": "cp.cap.memory",
  "jti": "tok_mem_01J...",
  "sub": "u_zhangsan",
  "actor_type": "agent_runtime",
  "tenant_id": "t_acme",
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
> **管理台权限码枚举（出现在 `admin_perms` 或 `cp.access` 票中）**：`memory.proposal:review`、`memory.seed:execute`、`memory.ops:debug`、`memory.team:write`。

#### C.2 本仓库精确改造 Checklist
- [ ] **替换鉴权模块**（`viking-bridge/server/src/auth/mod.rs`）：引入 `cp-auth-sdk`，支持 Ed25519 `cp.cap.memory` / `cp.access` JWT 与内网 Trusted 头；彻底移除 `ADMIN_TOKEN`、旧共享 HS256 与全局环境变量 `ALLOW_TEAM_DIRECT_WRITE`。
- [ ] **细粒度路由裁决**（`routes/{internal,compat_mem0,admin}.rs`）：
  - `/internal/memory/{search,memories}`：仅召回 `scope_rights.<scope>` 含 `"read"` 的域；**无条件丢弃请求体中客户端伪造的 `tenant_id/user_id/workspace_id`**。
  - `/internal/memory/remember` & `DELETE /memories/{*id}`：严格校验对应域含 `"write"` / `"delete"`。
  - `POST /internal/memory/proposals`：要求 `scope_rights.team` 含 `"propose"`。
  - `/internal/memory/compat/mem0/*`：`X-API-Key` 或 `Authorization` 直接透传 `cp.cap.memory` JWT，走完全相同的 `scope_rights` 裁决（**沙箱 `dsh-mnemon-provider-mem0` 0 行改动**）。
  - `/api/memory/proposals/{id}/approve|reject` → 强校验 `memory.proposal:review`；`/api/memory/seed` → `memory.seed:execute`；`/api/memory/{overview,jobs,search-debug}` → `memory.ops:debug`。
- [ ] **新增秒级撤权端点**：实现 `POST /internal/auth/revoke`（仅内网 `X-Service-Key`，按 1.4 规范写本地 Redis 撤权表）。
- [ ] **审计回流**：记忆删除、提案审批通过/驳回、越权拒绝事件异步批量上报至 `CP_AUDIT_INGEST_URL`。
- [ ] **更换抽取模型 VK**：部署配置里把旧测试 Key `mem0-test` 替换为控制面为服务账号 `svc-memory-engine` 托管的专用 Bifrost VK。
- [ ] **管理台前端**（`viking-bridge/web`）：去掉独立 Token 输入框，支持以 `VITE_BASE_PATH=/memory/` 嵌入控制面门户并复用会话。
- [ ] **严禁改动**：OpenViking（PG+S3）本体、离线 `memory-embedder:v2`、`dsh-mnemon-provider-mem0` 插件。

#### C.3 验收标准（DoD）
1. 携带 `team: ["read", "propose"]` 的沙箱票直写 `team` 或调 `approve` 接口必返 **`403`**，但提交 `POST /internal/memory/proposals` 成功。
2. 经由 `/internal/memory/compat/mem0/search` 尝试伪造 `filters.user_id = "other_user"` 被强制锁死或 **`403`** 拦截，0 越权泄漏。
3. 收到 `POST /internal/auth/revoke` 后 **< 1 秒内**旧门票所有数据面与管理台请求全返 **`401`**。

---

### ✂️ 分发卡 D：发给本机 `bifrost`（`agent-gateway`）

> **目标仓库/目录**：`agent-gateway`（Maxim Bifrost OSS `v2.9.1` + Caddy `launchd`）
> **改造量评估**：极小（约半天，**0 行 Go 代码改动**，纯配置加固 + 存量收编）｜**核心定位**：纯数据面模型/MCP 执行与原生 Governance 落点。

#### D.1 精确配置改造 Checklist
- [ ] **锁死 `:15000` 管理端口**（改 `config/Caddyfile`）：
  - 将 `:15000` 监听收窄为 `http://127.0.0.1:15000, http://192.168.5.2:15000`（严禁监听 `0.0.0.0:15000` 暴露给局域网/Tailscale）；
  - 增加请求头硬门禁：无 `X-CP-Bifrost-Bridge: {$CP_BIFROST_BRIDGE_SECRET}` 直接返回 `403`；
  - 将 `CP_BIFROST_BRIDGE_SECRET` 写入 `agent-gateway/.env`（`chmod 600`）并同步交给 `control-plane` 密文保管。
- [ ] **保持其余 3 平面不变**：`:8088`（统一 LLM/MCP 数据面）、`:15020`（Prometheus 指标）、`:15021`（本地健康探活）**零中断保留**。
- [ ] **开启零停机 VK 轮换冷却期**：确认 `config_client` 中 `enforce_auth_on_inference=1`、`enforce_governance_header=1`、`enforce_vk_object_ownership=1`（现网已开启），将 `vk_rotation_cooldown_ns` 设为 `600000000000`（10 分钟）。
- [ ] **控制面治理对象命名约定（防止人工误改）**：
  - 所有由控制面创建的 Customer / Team / Virtual Key 均携带前缀 `cp:` 与 `metadata.managed_by = "control-plane"`，由控制面每 5 分钟漂移对账守护。
- [ ] **现网存量 4 把 VK & 5 个 MCP 收编动作**：
  1. `personal-external-cli` → 保留原值收编为超管个人 CLI 钥匙（`vk_user_cli`）；
  2. `mem0-test` → 替换为服务账号 `svc-memory-engine` 的 `vk_service`；
  3. `macmini-monitor-probe` → 收编为只读服务账号 `svc-host-monitor` 的 `vk_service`（仅限 `/v1/models`）；
  4. `agent-hub-sandboxes` → 待 `agent-platform` 灰度切完动态隔离 VK 后置 `is_active: false` 正式退役；
  5. 5 个 MCP 中，**高危 `mac_host_monitor` 仅授权 `platform_super_admin`**；`context7` 默认放行开发角色；`Notion`/`Vercel`/`Cloudflare` 按角色分工具放行且依托独立 VK 隔离每用户 OAuth。

#### D.2 验收标准（DoD）
1. 从局域网或本机不带 `X-CP-Bifrost-Bridge` 头访问 `:15000` 必返 **`403`**；`./scripts/ctl.sh health` 与 `:8088` / `:15020` / `:15021` 全部绿灯。
2. 通过控制面新建测试用户并绑定普通开发模板，1 秒内本机 Bifrost 自动出现对应隔离 VK；拿该 VK 调 `context7` 成功、调 `mac_host_monitor` 必返 **`403`**。
3. 在控制面冻结测试用户，1 秒内该 VK 在 Bifrost 中 `is_active` 变为 `false`，调 `:8088/v1/chat/completions` 立即 **`401`**。

---

### ✂️ 分发卡 E：同步知会 `design-spec`（视觉与后台交互一致性对齐）

> **目标仓库**：`kijun`（`design-spec`）
> **动作**：无需改动 `design-spec`，仅作双向契约确认。

- `control-plane` 前端管理台归入 **`Tier 1 强制同源`**，100% 消费 `design-spec` 的 `--ah-*` 语义 Token、Light/Dark 双主题与共享键 `ah-theme-preference`。
- 严格落地 `06-admin-console-patterns.md` 规范：48px Topbar + App Switcher + 克制 `PROD` 徽标、`compact` RBAC `PermissionMatrix`（含「最终生效权限模拟器」）、L2 高危操作 **Type-to-Confirm**、审计详情直接复用 `DiffViewer` 展示 `before_state` / `after_state`。
- 若 `control-plane` 阶段沉淀出通用型「权限模拟检查器（RBAC Simulator）」或「凭证轮换卡片」，将按 `08-adoption-and-governance.md` 提 RFC 反哺回 `design-spec` 组件库。

---

## 第三部分：跨项目协作排期与联调顺序（避免互相干等）

```text
第 1 周（M0）   control-plane 建库 + 发测试版 cp-auth-sdk (Rust/TS) + 冻结本交接文档 v1.0
                   ├──► 各项目拿到本交接卡即可基于测试 Ed25519 公私钥并行编码！
第 2~3 周（M1） control-plane 完成登录/RBAC/JWKS/mint-sandbox-bundle 接口
第 4~5 周（M2） 本机 bifrost 先行收口 `:15000` + 收编 4 VK（半天即见效）
                   └──► filebase 与 mem0 同步联调 JWKS 验签、项目同步与撤权
第 6 周（M3）   agent-platform 开双轨灰度切动态四件套 + 退役全局超级 VK + 红蓝 <1s 封杀验收
第 7~8 周（M4） control-plane 管理台全量交付与灾备演练
```

### 完整参考文档索引（本仓库内）
- 总架构与术语：[01-architecture.md](./01-architecture.md)
- 统一 RBAC 与 15 表 DDL：[02-rbac-data-model.md](./02-rbac-data-model.md)
- 四服务详细契约与「张三的一天」：[03-service-integrations.md](./03-service-integrations.md)
- 安全防线、管理台与部署迁移：[04-security-console-deployment-roadmap.md](./04-security-console-deployment-roadmap.md)
- 下层精确改造与 5 大控制闭环：[05-downstream-refactoring-and-control-loops.md](./05-downstream-refactoring-and-control-loops.md)
- 交互式架构评审报告：[architecture-report.html](./architecture-report.html)
