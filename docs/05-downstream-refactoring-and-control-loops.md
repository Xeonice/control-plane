# 05. 下层系统精确改造规划与控制面 5 大控制闭环

> **30 秒看懂本章**：
> 这份文档专门回答动工前最关键的两个问题：
> 1. **上半篇（下层改什么）**：把 4 个下级服务拆到**具体文件、具体函数、具体表和配置文件**，写清楚每一处「**删什么老逻辑、加什么新接口、哪些代码坚决不动**」。
> 2. **下半篇（改完怎么控）**：下层改造完成后，`control-plane` 并不是靠“每次请求都去问总控”这种又慢又脆的方式管下级，而是靠 **5 个标准控制抓手（发证 / 下发 / 安检代理 / 紧急拉闸 / 巡检自愈）** 把 4 个服务牢牢握在手里，连“某台服务临时断网怎么办”也一并兜底。

---

## 一、先打个比方：下层改造 + 总控控制的整体关系

把 4 个下级服务想象成园区里的 4 栋业务楼：
- **下层改造（只做一次）** = 给每栋楼统一拆掉五花八门的旧锁，装上同一款**「标准化智能门锁（`cp-auth-sdk`）+ 一个应急断电盒（`/internal/auth/revoke`）」**；Bifrost 这栋楼连门都不用拆，只需把后门 `:15000` 焊死只留给总控走内部连廊。
- **总控控制（日常运转）** = 总控室靠 5 个遥控器指挥整座园区：
  1. **发防伪门禁卡（入口发证）**——卡面写死能进哪间屋、能干什么活、有效期 15 分钟；
  2. **主动改门锁名单（编排下发）**——在总控改完预算/模型/MCP 白名单，后台自动推给 Bifrost 与 Filebase；
  3. **贵重物品走总控安检门（代理收口）**——想动 Bifrost 厂商密钥/全局配置，必须先过总控检查角色并录录像（Diff 审计）；
  4. **红色紧急断电按钮（秒级拉闸）**——员工离职，按一下按钮，4 栋楼 1 秒内同时拉黑门禁卡、踢断终端、停沙箱、关掉模型副卡；
  5. **每 5 分钟巡逻查岗（漂移自愈 + 审计回流）**——防止某栋楼断网漏接指令，或有人偷改配置，巡逻队发现不一致自动刷回总控版本。

---

## 二、上半篇：下层 4 个系统到底改什么？（精确到文件与函数）

### 2.0 公共前提：控制面先交付 2 个极薄 SDK（大幅减轻下层改造）

下级服务**不要自己写 JWT 验签、公钥缓存、Redis 黑名单查询或 Trusted 头校验**。控制面 M1 阶段直接产出两个约 300 行的共享包：
- Rust 服务（`agent-platform` `hub-server`、`filebase`、`mem0` `viking-bridge`）直接引入 **`cp-auth-sdk`** Crate；
- TS 服务（`agent-platform` `apps/hub`、DSH 插件）直接引入 **`@cp/auth-sdk`** 包。

下游业务路由接入后长这样（仅需 2~3 行声明，零样板代码）：
```rust
// 下游 Rust 服务路由示例：把原来的 authenticate_headers() 替换掉即可
async fn get_ops_overview(
    auth: CpAuth, // 自动完成：Ed25519 JWKS 验签 + Redis 撤权比对 + 解析租户/项目权限
    State(state): State<AppState>,
) -> Result<Json<OpsOverview>, ApiError> {
    auth.require_perm("agent.ops:read")?; // 无权自动返回标准 403 + 缺失权限提示
    // ...原有业务逻辑一行不用改
}
```

---

### 2.1 下层一：`agent-platform` 精确改造清单（4 个中改造最多，约 4~5 天）

> 核对真实源码路径：Rust `agent-hub/hub-server/src`（以及历史 TS `apps/hub/src` 对照结构）。

我们在核对源码时，除了“无 RBAC + 共用全局超级 Bifrost Key”外，还额外挖出 **3 个必须在本次顺手修掉的历史隐患**：
- **隐患 A（`scheduler.rs:351`）**：旧版签 `SANDBOX_JWT` 时把 `sub` 填成了临时 `sandbox_id`（`sbx_...`）而不是人类用户 ID，导致沙箱里 `mem0` 的个人记忆归属到了会销毁的沙箱 ID 上！
- **隐患 B（`routes/mux_proxy.rs:129`）**：终端/HTTP 代理只检查 `session.tenant_id == user.tenant_id`，**同公司任意同事只要知道会话 ID 就能直接连进你的沙箱终端**！
- **隐患 C（`migrations/0001_schema.sql:46`）**：`user_profiles` 主键是 `tenant_id`，导致**全公司共用同一份个人配置**！

#### 精确 Before → After 改造表

| 改动类型 | 精确位置（Rust / TS 对应） | 原来怎么写的（Before） | 改成什么样（After） |
| :--- | :--- | :--- | :--- |
| **砍掉旧鉴权** | `hub-server/src/auth/jwt.rs`<br>`apps/hub/src/auth/jwt.ts` | 共享 HS256 `JWT_SECRET` + `AUTH_DEV_TOKEN` 裸奔口令；本地自己签 `UserJwt` 和 `SandboxJwt` | 替换为 `cp-auth-sdk`：拉控制面 `/.well-known/jwks.json` 验 **Ed25519**；灰度期保留 `AUTH_COMPAT_LEGACY` 开关，切主后**彻底删除本地签票与 `AUTH_DEV_TOKEN`** |
| **路由全量加锁** | `hub-server/src/routes/{sessions,workspaces,events,llm,health,mux_proxy}.rs`<br>`apps/hub/src/modules/*/routes.ts` | 所有接口只调 `authenticate_headers()`，只判同租户、不判角色与项目归属 | ① 运维大盘 `/api/ops/*`、`/api/metrics/summary`、`/api/scheduler/status` 锁 `agent.ops:read`<br>② `/api/llm/providers*`、`/api/llm/sync-sandboxes` 锁 `agent.llm_config:manage`<br>③ `/api/sessions`、`/api/workspaces` 按 `auth.allowed_projects()` 过滤<br>④ `mux_proxy.rs` 额外校验**会话归属者或项目负责人** |
| **沙箱动态领四件套** | `hub-server/src/sandbox/lifecycle.rs` (`build_sandbox_env_vars` & `ensure_running`)<br>`hub-server/src/sandbox/scheduler.rs` (`create_session`) | 本地签 `SANDBOX_JWT`（`sub=sandbox_id`）+ 硬塞全局静态 `config.agent_gateway_sandbox_key` | 调控制面内网接口 **`POST /internal/v1/tokens/mint-sandbox-bundle`**，传入真实 `owner_principal_id` 与 `project_id`，拿回并写入 `/run/dsh/session.env`：<br>• `SANDBOX_JWT`（`sub=u_zhangsan`，权限衰减版）<br>• `AGENT_GATEWAY_API_KEY`（**张三在该项目的隔离 Bifrost VK**）<br>• `DSH_SESSION_FILEBASE_TOKEN`（Filebase 能力票）<br>• `HUB_MEMORY_TOKEN`（Memory 能力票）<br>唤醒沙箱时同步自动续签刷新 |
| **微调沙箱启动脚本** | `sandbox-image/entrypoint.sh` | `memory.patch.yml` 固定把 `SANDBOX_JWT` 当记忆 Key | 改 2 行：优先读 `HUB_MEMORY_TOKEN`（为空时回退 `SANDBOX_JWT`），`cordis.patch.yml` 读取 `DSH_SESSION_FILEBASE_TOKEN` |
| **新增数据库增量迁移** | `migrations/0004_principal_ownership.sql` *(新增)* | `sessions`/`sandboxes` 无创建人字段；`user_profiles` 按 `tenant_id` 主键 | `ALTER TABLE sessions/sandboxes ADD COLUMN owner_principal_id TEXT;`；将 `user_profiles` 主键升级为 `(tenant_id, principal_id)` |
| **新增紧急撤权端点 + WS 注册表** | `hub-server/src/routes/internal_auth.rs` *(新增)*<br>`hub-server/src/routes/mux_proxy.rs` | 无撤权能力；WS 连上后直到沙箱销毁才断 | 新增内存 `ActiveWsRegistry` 记录 `(principal_id, project_id) -> WS CancelHandle`；新增 **`POST /internal/auth/revoke`**（仅内网 `X-Service-Key`）：写 Redis 黑名单 + 立即关闭匹配 WS 连接 + 若 `pause_sandboxes=true` 自动调用 `lifecycle.pause()` 暂停该员工活跃沙箱 |
| **控制台前端换登录** | `hub-console`（React SPA） | 手工粘贴 Bearer Token / `hub_user_token` | 去掉本地登录/填 Token 框，未登录统一跳转控制面 SSO 登录页，请求自动携带控制面会话凭证；按用户权限控制运维大盘与 LLM 配置页显隐 |

> **明确不动的部分（零风险）**：OpenKruise WarmPool 调度核心、双轨分叉逻辑（`busy_fork`/`dedicated`）、S3 工作区快照、`TrafficPolicy` 零东西向隔离规则、L1–L3 Prometheus 采集与 Grafana 面板——**全部一行不动**！

---

### 2.2 下层二：`filebase` 精确改造清单（最小，无历史包袱）

> 核对基准：`filebase/docs/02-data-model-rbac-audit.md` 与 `filebase/docs/03-integrations.md`。

`filebase` 原设计已经把用户/RBAC 彻底外包给了控制面，在 M1/M2 按既定路线编码时只需对齐以下 **4 个接口约定**：

| 改动项 | 具体内容 | 为什么要做 |
| :--- | :--- | :--- |
| **1. 验签直接接 `cp-auth-sdk`** | 在 `crates/filebase-core` 引入 `cp-auth-sdk`，开启 Ed25519 JWKS 自动轮换拉取（替代手工配置对称密钥） | 控制面轮换签发私钥时，`filebase` 全程零重启自动无缝切换 |
| **2. 补 1 个内网项目同步口** | 新增 `POST /internal/projects` 与 `PATCH /internal/projects/{id}`（仅模式 A `X-Service-Key` 可调） | 控制面建项目/改默认 DLP 时主动推送，保证两边的 `project_id` 是**同一个 UUID** |
| **3. 兑现秒级撤权端点** | 按原文档实现 `POST /internal/tokens/revoke`，同时支持按 `jti`、按 `(actor_id)`、按 `(actor_id, project_id)` 写入 Redis 截止时间戳 | 员工冻结或被移出项目时，< 1 秒拦截其浏览器上传、Collabora WOPI 保存和沙箱 MCP 调用，并写 Outbox 清理 OpenViking |
| **4. 兑现审计回调推送** | `filebase-worker` 按 `audit_events.forwarded_at IS NULL` 批量 POST 到控制面 `POST /internal/v1/audit/ingest` | 让控制面统一审计中心能查到文件下载、DLP 拒载、WOPI 改文档记录 |

> **明确不动的部分**：9 张核心 PG 表结构、RustFS S3 直传数据面、Collabora Online WOPI 锁与中文字体、MinerU/Docling 单卡 GPU 串行解析——**全部按原定稿不变**！

---

### 2.3 下层三：`mem0`（`viking-bridge` + OpenViking）精确改造清单（约 1~2 天）

> 核对基准：`mem0/docs/openviking-adapter-design.md` 与 `poc/hub-memory-proxy/auth.py`。

| 改动对象 | 原来怎么做的（Before） | 改成什么样（After） |
| :--- | :--- | :--- |
| **`viking-bridge/server/src/auth/mod.rs`** | 独立 `ADMIN_TOKEN` + 共享 HS256 `SANDBOX_JWT` + 粗糙的 `role == "admin"` 与 `ALLOW_TEAM_DIRECT_WRITE` 开关 | 引入 **`cp-auth-sdk`**：验签 `cp.cap.memory` JWT（或内网 Trusted 头），直接解析门票里的 `scope_rights`（`personal`/`workspace`/`team` 各自动作）和 `admin_perms` |
| **`viking-bridge/server/src/routes/{internal,compat_mem0,admin}.rs`** | `/api/memory/*` 仅校验已登录或全局 `ADMIN_TOKEN`；`team` 写靠开关 | 精确按门票裁决：<br>• 数据面按 `scope_rights` 放行/拒绝<br>• 审批提案锁死 `memory.proposal:review`<br>• Seed 锁死 `memory.seed:execute`<br>• 检索精排调试台 & 健康大盘锁死 `memory.ops:debug` |
| **`viking-bridge` 新增撤权端点** | 无 | 新增 **`POST /internal/auth/revoke`**（仅内网 `X-Service-Key`），写本地 Redis 吊销时间戳，与 `filebase` 完全对称 |
| **部署配置（Helm / Compose 环境变量）** | 抽取用的模型钥匙手工填 `mem0-test` VK | 替换为控制面为服务账号 **`svc-memory-engine`** 托管下发的专属 Bifrost VK，实现“记忆抽取费用”与“用户推理费用”独立记账 |
| **`viking-bridge/web`（5 页管理台）** | 独立 Token 登录框 | 去掉手填 Token，支持同域嵌入控制面门户（`VITE_BASE_PATH=/memory/`）并自动复用控制面会话 |

> **明确不动的部分**：底层 **OpenViking（PG+S3）本体零改动**（继续跑 `auth_mode="trusted"`）、离线 `memory-embedder:v2`（向量+精排）零改动、沙箱里的 **`dsh-mnemon-provider-mem0` 插件零改动**（继续打 `/internal/memory/compat/mem0/*` 零改兼容层）！

---

### 2.4 下层四：本机 `bifrost`（Maxim Bifrost OSS `v2.9.1`）精确改造清单（0 代码，约半天）

> 核对基准：`agent-gateway/config/Caddyfile` 与 `data/bifrost/config.db`。

**Bifrost Go 程序本身零改动**，仅做 **3 项配置与运维操作**：

1. **改造 `config/Caddyfile` 的 `:15000` 管理段（锁死外网/局域网直连）**：
   ```caddyfile
   # Before（当前暴露给内网/Tailscale 任意主机）
   # :15000 { ... }

   # After（仅允许本机回环 + 宿主机 Docker/Colima 网桥上的 control-plane 访问！）
   http://127.0.0.1:15000, http://192.168.5.2:15000 {
       @blocked_metrics path /metrics /metrics/*
       handle @blocked_metrics { respond 403 }

       # 二重保险：要求携带仅 control-plane 持有的内网防越权头
       @missing_cp_secret not header X-CP-Bifrost-Bridge {$CP_BIFROST_BRIDGE_SECRET}
       handle @missing_cp_secret {
           respond `{"error":"direct_admin_blocked","message":"Use User Control Plane Admin Console"}` 403
       }

       reverse_proxy 127.0.0.1:8080 { flush_interval -1 }
   }
   ```
   > `:8088`（统一推理/MCP 数据面）、`:15020`（Prometheus 指标）、`:15021`（本地健康探活）**全部保持原样不中断**！

2. **核对 Bifrost 客户端全局安全开关（`config_client`）**：
   - 我们已查实本机 `config.db` 中 `enforce_auth_on_inference = 1`、`enforce_governance_header = 1`、`enforce_vk_object_ownership = 1` **全部已经是开启状态**！
   - 仅需将 `vk_rotation_cooldown_ns` 设为 `600_000_000_000`（10 分钟冷却期），即可原生支持控制面**零停机轮换 Virtual Key**。

3. **执行一次存量收编导入（`cp-ctl bifrost adopt`）**：
   - 将本机现有的 `personal-external-cli`、`mem0-test`、`macmini-monitor-probe` 3 把 VK 录入控制面 `bifrost_bindings` 加密托管（原值不变，不中断现有 CLI 与探活）；
   - 将现有 `context7`、`mac_host_monitor`、`Notion`、`Vercel`、`Cloudflare` 5 个 MCP Client 同步进控制面策略勾选清单，**立刻把高危 `mac_host_monitor` 默认从普通角色白名单中剔除**；
   - 待 `agent-platform` 切完动态隔离 VK 后，通过控制面把全局旧钥匙 `agent-hub-sandboxes` 置为 `is_active: false` 退役。

---

## 三、下半篇：改完以后，`control-plane` 怎么控制下级？（5 大闭环控制抓手）

下层改造完成后，4 个下级服务就变成了**「听指挥、守规矩、零私权」的执行引擎**。`control-plane` 通过下面 **5 套互为补充的闭环抓手** 实现 100% 集中管控：

```mermaid
flowchart LR
    CP["User Control Plane<br/>唯一控制大脑"]

    subgraph Loops["5 大标准控制抓手"]
        L1["① 入口发证控制<br/>(Ed25519 短效门票)"]
        L2["② 声明式编排下发<br/>(Outbox 推送配置/VK)"]
        L3["③ 管理面代理收口<br/>(强制过总控安检门)"]
        L4["④ 秒级紧急拉闸<br/>(4路并发撤权 &lt;1s)"]
        L5["⑤ 5分钟巡检自愈<br/>(+ 4端审计回流)"]
    end

    SVC["4 大下级服务<br/>agent-platform · filebase<br/>mem0 · 本机 bifrost"]

    CP --> L1 & L2 & L3 & L4 & L5
    L1 & L2 & L3 & L4 --> SVC
    SVC -.->|"状态核对 / 审计事件回流"| L5 --> CP
```

---

### 抓手 ①：入口发证控制 —— 「我给你发什么票，下游就死板放你干什么」
- **控制对象**：`agent-platform`、`filebase`、`mem0` 的所有高频数据面请求（浏览器、CLI、沙箱）。
- **怎么控**：
  - 用户或沙箱每次访问业务，必须拿着控制面刚算好并盖了 **Ed25519 私钥钢印** 的短效门票（TTL 15 分钟，沙箱 6 小时自动续签）。
  - 票面上已经把 5 步 RBAC 裁决后的**最终结论写死了**：能进哪几个 `allowed_projects`、有哪些 `caps` / `scope_rights`、允许不允许下载、水印文字是什么、`authz_epoch` 是第几代。
  - 下级服务收到请求后，用本地缓存的公钥 **0.1ms 验真**，完全照票面执行——**不需要查控制面数据库，不会拖慢业务，也绝不给下游自由发挥裁决的空间**。

### 抓手 ②：声明式编排下发 —— 「总控改完规则，后台主动推下去让下游变身」
- **控制对象**：`bifrost`（`Customer / Team / Virtual Key`）和 `filebase`（`projects` 与默认 DLP）。
- **怎么控**：
  - 凡是**下游本身有状态对象**的地方（最典型就是 Bifrost 的 Virtual Key 里的模型白名单、MCP 工具白名单、预算、限流），控制面内部维护一张「**期望状态（`desired_policy_hash`）**」。
  - 一旦你在控制面新建项目、增删成员、改角色、改策略模板，数据库在**同一个事务**里写下业务变更 + 一条 `outbox_events` 任务。
  - `cp-worker` 毫秒级抢占任务，主动调用：
    - `bifrost`：`POST/PUT http://127.0.0.1:15000/api/governance/{customers,teams,virtual-keys}`，直接把目标模型/MCP/预算刷进 Bifrost；
    - `filebase`：`POST/PATCH /internal/projects`，同步创建/更新同 UUID 项目与 DLP；
    - `agent-platform`：下次启动或唤醒沙箱来调 `mint-sandbox-bundle` 时，直接领走最新裁决的四件套与最新隔离 VK！

### 抓手 ③：管理面代理收口 —— 「高危管理动作，不让任何人绕过总控直达下级」
- **控制对象**：本机 `bifrost :15000`（以及未来需要收口的底层运维口）。
- **怎么控**：
  - 因为 `:15000` 已经在 Caddy 层锁死回环且强校验 `X-CP-Bifrost-Bridge` 头，任何浏览器和局域网机器都摸不到它。
  - 所有查看/修改 Bifrost 上游厂商 Key、MCP Server、模型路由、日志的请求，**必须走 `control-plane` 的 `/api/v1/bifrost-admin/*`**。
  - 控制面在转发前强制执行 **4 道安检**：
    1. **按路径+方法验 RBAC**（如没 `bifrost.provider:manage` 立刻 `403`）；
    2. **受控治理对象防误手改**（带 `managed_by=control-plane` 的 VK/Team 拒绝通过裸代理手改，必须走 RBAC 编排入口）；
    3. **租户日志行隔离**（租户管理员看 `/api/logs` 时，总控强制追加本租户过滤条件，绝看不到别的租户）；
    4. **自动录 Diff 审计**（写操作前先拉取旧值、操作后记录新值，脱敏写入不可变 `audit_events`，管理台用 `DiffViewer` 随时可回放）。

### 抓手 ④：秒级紧急拉闸 —— 「一键按下断电，4 端 < 1 秒齐停」
- **控制对象**：全部 4 个下级服务。
- **触发条件**：管理员点击「冻结账号」「移出项目」「添加显式 Deny」「强制踢下线 / 吊销泄露钥匙」。
- **怎么控**：
  1. 控制面把目标账号的 `authz_epoch` 加 1，立刻吊销数据库里所有 `auth_sessions` 和 `access_tokens`，并写入 `outbox_events` 紧急广播事件；
  2. `cp-worker` 在 **< 500ms** 内**4 路并发**打下级断电接口：
     - **`filebase`** (`POST /internal/tokens/revoke`) → 写本地 Redis 吊销截止时间 → 浏览器、Collabora WOPI、沙箱 MCP 瞬间 `401`（同时联动清 OpenViking 越权索引）；
     - **`mem0`** (`POST /internal/auth/revoke`) → 写本地 Redis 吊销截止时间 → 三域记忆读写与管理台瞬间 `401`；
     - **`agent-platform`** (`POST /internal/auth/revoke`) → 写 Redis + **立即切断该用户在 `ActiveWsRegistry` 中的全部 WebSocket 终端** + **自动调用 `pause` 暂停其活跃沙箱**；
     - **`bifrost`** (`PUT /api/governance/virtual-keys/{id} {"is_active": false}`) → 该员工的沙箱 VK 和本机 CLI VK 瞬间失活，模型与 MCP 调用全部 `401`！

### 抓手 ⑤：5 分钟巡检自愈 + 反向审计闭环 —— 「不怕断网漏推，不怕私改，全网看得见」
- **怕不怕下发指令时，Bifrost 或某个服务恰好在升级重启？**
  - **第一层兜底（Outbox 退避重试）**：推失败的任务自动按 `5s → 15s → 60s` 重试，超限进 `dead_letter` 并在管理台首页亮红灯告警；
  - **第二层兜底（5 分钟漂移对账 Reconciler）**：`cp-worker` 每 5 分钟拉取 Bifrost 实际状态，与控制面数据库里的 `desired_policy_hash` 逐一比对。只要发现**漏建、漏停、预算不对、或者有人直接连 SQLite 偷改了某个受管 VK**，巡逻器立刻把控制面的期望配置**强制刷回去覆盖**，并记一条 `bifrost.drift_remediated` 告警审计！
- **怎么知道下级有没有乖乖执行？**
  - `agent-platform`、`filebase`、`mem0` 将关键访问与拦截事件（如 `access.denied`、DLP 禁下载拦截、WOPI 保存、沙箱启停、记忆删除）异步推送到控制面 `POST /internal/v1/audit/ingest`。管理员在控制面「统一审计中心」里搜一个人的名字，就能看到他在 **5 个系统里的完整足迹**。

---

## 四、Day-2 实战对照表：在控制面点一个按钮，4 个下级分别发生什么？

这张表就是改完之后的**日常运营说明书**——你点任何一个操作，4 个下级的反应 100% 确定可预测：

| 管理员在 `control-plane` 的操作 | `agent-platform` 反应 | `filebase` 反应 | `mem0` 反应 | 本机 `bifrost` 反应 | 生效时间 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **1. 新建项目「支付重构」** | 无需建表，立即可按该项目 ID 建沙箱 | 总控调 `/internal/projects` 创建同 UUID 项目与默认 DLP | 无需预建，按 `t:{tid}:w:{pid}` 隔离 | Outbox 自动在租户 Customer 下建对应 **Team** 与预算 | **< 1s** |
| **2. 拉张三进项目（开发角色）** | 张三立刻能建该项目的云端沙箱 | 张三新换的门票自动含该项目 + 6 项 `caps` | 张三可读写 `personal`/`workspace`，可提 `team` 提案 | Outbox 自动为张三签发隔离 **`vk_user_project`** 与 **`vk_user_cli`** | **< 1s** |
| **3. 改开发策略模板（禁某模型 / 缩减 MCP 工具 / 改禁下载）** | 下次续签/启沙箱拿到最新约束 | 广播撤权促使浏览器静默换新票，立刻强制禁下载 + 新水印 | 若含记忆策略改动则同步换新票 | Outbox 批量 `PUT` 更新所有关联成员的 VK（模型/MCP/预算即时生效） | **< 1s** |
| **4. 对张三临时加一条 `Deny`（如禁下载）** | 无影响（正常跑沙箱） | 立即撤旧票，换发的新票自动剔除 `download` 且 `dlp.allow_download=false` | 无影响 | 若 Deny 涉及 `bifrost.*`，Outbox 同步收紧对应 VK | **< 1s** |
| **5. 把张三移出「支付重构」项目** | 仅断开张三在**该项目**的 WS 并暂停该项目沙箱（他在别的项目不受影响） | 调 `/internal/tokens/revoke(actor, project)` 立刻禁止再访问该项目文件 | 撤销张三在该 `workspace` 的记忆票 | 仅将张三的 `vk_user_project(支付)` 置为 **`is_active=false`**（个人 CLI VK 与其他项目不受影响） | **< 1s** |
| **6. 冻结离职员工张三（Type-to-Confirm）** | 踢断全部 WS + 暂停张三名下**全部**活跃沙箱 | 全部旧票按 `actor_id` 拉黑，立即 `401` | 全部旧票按 `actor_id` 拉黑，立即 `401` | 张三名下**全部**沙箱 VK 与 CLI VK 瞬间置 `is_active=false` | **< 1s** |
| **7. 轮换 Bifrost 密钥 / 轮换 Ed25519 签发私钥** | 下次心跳/唤醒无缝刷进新 VK；旧/新公钥平滑过渡 | 自动拉取新 `/.well-known/jwks.json`，双公钥平滑验签 | 自动拉取新 JWKS，零报错 | 复用 Bifrost `previous_value` 10 分钟冷却期，**旧沙箱不断线无感切换** | **零中断** |
| **8. 某下级服务重启断网 2 分钟期间发生了改权** | 恢复后 Outbox 自动补推撤权；同时下游可按 `authz_epoch` 兜底对齐 | 恢复后 Outbox 自动补推 `revoke` / `projects` | 恢复后 Outbox 自动补推 `revoke` | 恢复后 Outbox 重试 + **5 分钟 Reconciler 自动检测漂移并强制刷齐** | **自动自愈** |

---

## 五、边界兜底：万一 `control-plane` 自身重启或短暂宕机怎么办？

控制面收口所有权限后，最怕“控制面一重启，全网业务瞬间崩盘”。我们的设计对不同操作采取**精准分级的容错策略**：

| 场景 | 控制面短暂不可用（如升级重启 30 秒）时的行为 | 策略类型 | 为什么这样最稳妥？ |
| :--- | :--- | :---: | :--- |
| **已登录用户/已运行沙箱继续用 `filebase` / `mem0` / `agent-platform`** | **完全不受影响！** 下游凭本地缓存的 Ed25519 公钥独立验签放行（直至 15m/6h 门票自然过期） | **优雅续跑** | 消除强耦合雪崩，日常升级维护对正在跑的 Agent 零感知 |
| **沙箱与 CLI 调用 Bifrost `:8088` 推理与 MCP** | **完全不受影响！** 它们持隔离 VK 直连 Bifrost 数据面，不绕道控制面 | **数据面零依赖** | 保证模型推理延迟零增加、控制面不成为推理瓶颈 |
| **新登录、新签发门票、新启动沙箱、改权限、访问 Bifrost 管理面** | **严格拒绝（`503 Service Unavailable`）**，绝不降级为“无鉴权放行” | **Fail-Closed（安全闭环）** | 宁可短暂等待 30 秒重启，也绝不开安全后门 |
| **控制面恢复上线后** | `cp-worker` 自动补发积压 Outbox 事件，5 分钟对账器自动对齐全部状态；生产环境支持 `cp-server` 多副本 HA 实现零停机升级 | **自动闭环** | 最终一致性 100% 保证 |

---

## 六、建议的改造推进顺序（最省心、零风险）

```text
Step 1: 先把 control-plane 底座 + cp-auth-sdk (Rust/TS) 建起来（此时 4 个下级零改动）
   ↓
Step 2: 最先接管本机 bifrost（0 代码改配置 + 收编 4 VK，最快拿到“分模型/分 MCP/控预算”收益）
   ↓
Step 3: 顺手对接 filebase（新项目直接按契约写，零返工）
   ↓
Step 4: 对接 mem0 / viking-bridge（抽离服务时顺手接入 cp-auth-sdk 与撤权口）
   ↓
Step 5: 最后双轨灰度切换 agent-platform（先开兼容开关灰度新沙箱隔离 VK → 稳定后关旧后门 + 退役全局超级 VK）
```
