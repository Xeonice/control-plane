# 01. 总体架构与设计哲学（先讲明白道理，再看技术实现）

> **30 秒看懂本章**：
> 把你的整套 AI 基础设施想象成一座「现代科技园区」——
> - **`agent-platform`** 是「云端工位/实验室」（开沙箱跑代码）
> - **`filebase`** 是「机密档案室」（存资料、在线协同改文档、加防泄密水印）
> - **`mem0`（OpenViking / `viking-bridge`）** 是「团队大脑/知识记忆库」（记个人习惯、项目决策、团队规范）
> - **`bifrost`** 是「算力与工具加油站」（管所有大模型 API Key 与外部 MCP 工具）
>
> **以前的问题**是：4 栋楼各自摆了个简陋门卫（有的甚至没锁门），员工得记好几套暗号，离职时还要跑 4 栋楼挨个收钥匙。
> **`control-plane`（基准用户控制面）** 就是新建一座唯一的**「园区总门禁与人事中心」**：办入职、配角色、发门禁卡、改权限、离职一键注销，全在这里一步搞定，4 栋楼只管认它的防伪门禁卡！

---

## 1. 大白话术语词典（先统一黑话，后面读起来毫不费力）

文档里不可避免会出现几个安全与架构术语，下面先用最直白的话讲清楚它们分别是什么：

| 术语 | 大白话翻译 | 生活类比 | 在本系统里的作用 |
| :--- | :--- | :--- | :--- |
| **AuthN（认证）** | **「证明你是谁」** | 进园区刷身份证/人脸 | 登录校验：本地密码、MFA 动态码、或企业 SSO（飞书/钉钉/OIDC/LDAP） |
| **AuthZ / RBAC（授权）** | **「证明你能干嘛」** | 门禁卡里写着能进几楼、能不能进档案室 | 按「用户 + 角色 + 作用域」算出精确的允许/禁止动作清单 |
| **Tenant（租户）** | **「一家公司 / 独立大团队」** | 园区里的 A 公司、B 公司，物理隔离 | 最外层数据隔离边界；不同租户的数据、账单、记忆、文件 100% 互不可见 |
| **Project / Workspace** | **「一个具体项目空间」** | 公司内部的「支付重构项目组」 | 跨 4 个服务的统一协作单元：挂同一套代码沙箱、同一份项目资料、同一层项目记忆、同一个 Bifrost 预算池 |
| **Ed25519 / JWKS** | **「总控独占防伪钢印 + 全网验钞机」** | 印钞厂有私钥印章，商店只有验钞机 | 控制面用私钥签发令牌，4 个下辖服务只需公钥验证真伪；哪怕某台下辖服务被黑，也造不出假令牌 |
| **Capability Token** | **「写死权限的短效景区通票」** | 票面写着：张三、仅限 A 园区、禁止拍照、30 分钟失效 | 发给浏览器/沙箱直连 `filebase`/`mem0` 的短效 JWT，自带项目白名单、动作白名单和 DLP 水印策略 |
| **Trusted Header** | **「内部专属通道通行证」** | 园区工作人员走内部连廊，保安核对工作牌即可 | 仅限控制面后端内网调用下游纯引擎时使用的受信任透传头（对外网入口强制剥离防伪造） |
| **Virtual Key (VK)** | **「限额公司副卡」** | 不把老板的无限额黑卡给员工，每人发一张限额、限商户的副卡 | Bifrost OSS 原生机制：每张 VK 锁定可用模型、可用 MCP 工具、预算上限和速率限制 |
| **Transactional Outbox** | **「记账和贴快递单绑在同一笔交易里」** | 银行扣款和出回执原子绑定，绝不会扣了钱不发通知 | 权限改动写库的同时写待发事件表，后台工人保证 100% 推送到 Bifrost 和 3 个服务，绝不漏同步 |

---

## 2. 现状摸底：为什么 4 套服务必须被完全接管？

我们直接检查了 Orca `dsh-project-dep` 分组下各仓库的真实源码与本机 Bifrost 数据库，发现以下 **5 个核心隐患**：

1. **`agent-platform`（含 TS `apps/hub` 与 Rust `hub-server`）处于“无 RBAC 裸奔”状态**
   - 现有 `JwtService` 只认 `AUTH_DEV_TOKEN`（如 `dev-user-token:tenant-a`）或仅含 `{ sub, tenantId }` 的扁平 HS256 JWT，**没有任何角色或权限字段**。
   - `/api/llm/providers`（改模型供应商）、`/api/llm/sync-sandboxes`（推全量沙箱）、`/api/ops/overview`（运维大盘）、`/api/sessions/{id}`（删会话）全部只校验「已登录」，意味着**普通成员也能做管理员的事**。
   - 所有云端沙箱启动时被硬编码注入同一把全局静态 Bifrost 密钥 `AGENT_GATEWAY_SANDBOX_KEY`（即现网 `agent-hub-sandboxes` VK，且 `allow_all_providers = 1`），**完全没有按人/按项目隔离模型额度与 MCP 工具**。

2. **`filebase` 架构已“留好插座”，正等着控制面插电**
   - `filebase` 设计定稿已明确砍掉 `tenants`/`users`/`project_members`/`artifact_acls` 四张表，定位为纯引擎，只认控制面签发的 **Capability JWT** 和 **Trusted 头**，并暴露了 `/internal/tokens/revoke` 撤权端点。没有上层控制面，这套设计就缺了“大脑”。

3. **`mem0`（`viking-bridge` + OpenViking）权限粒度过粗**
   - 现有 `can_write_scope` 仅靠沙箱 JWT 里的 `role == "admin"` 或全局环境变量 `ALLOW_TEAM_DIRECT_WRITE` 粗放放行。
   - 管理台 `/api/memory/*`（浏览全部记忆、批准/驳回 Team 提案、冷启动 Seed、检索精排调试）没有区分普通成员、项目负责人与租户管理员。

4. **本机 `bifrost`（Maxim Bifrost OSS `v2.9.1`）开源版天生缺 RBAC**
   - 核对现网 SQLite `config.db` 与官方源码文档确认：Bifrost OSS 仅内置 **Customer → Team → Virtual Key + Budget + Rate Limit + MCP 工具白名单**，而**用户、角色、SSO、审计日志均属商业 Enterprise 版专属**。
   - 当前 `:15000` 管理后台只有单一超管账密；`:8088` 数据面仅有 4 把手工创建的 VK（`agent-hub-sandboxes`、`macmini-monitor-probe`、`personal-external-cli`、`mem0-test`）以及 5 个 MCP 客户端（`context7`、`mac_host_monitor`、`Notion`、`Vercel`、`Cloudflare`），无法按员工角色做自动化治理。

5. **跨服务身份断裂与“离职撤权”无法闭环**
   - 同一份项目协作，在 `agent-platform` 叫 `workspace_id`，在 `filebase` 叫 `project_id`，在 `mem0` 叫 `t:{tid}:w:{wid}`，在 `bifrost` 叫 `team_id`。没有统一控制面作为 ID 真源，就永远无法实现**「一次建项目，四端自动开通；一点冻结员工，四端 1 秒全部拦截」**。

---

## 3. 全局架构拓扑与五方职责边界

### 3.1 逻辑分层架构图

```mermaid
flowchart TB
    subgraph Clients["入口终端（人类用户 / CLI / 云端沙箱）"]
        Web["统一门户 & 管理台 SPA<br/>(遵循 design-spec --ah-* 规范)"]
        DSH["DSH 工作台 / 本地 CLI<br/>(Claude Code / Codex / dsh)"]
        SB["云端沙箱 Pod<br/>(OpenKruise WarmPool · 零东西向互通)"]
    end

    subgraph CP["User Control Plane（基准用户控制面 · 唯一 IAM/RBAC 真源）"]
        direction TB
        AuthN["认证网关 AuthN<br/>本地账密(Argon2id)+MFA<br/>OIDC / OAuth2 / LDAP SSO<br/>PAT & Service Account"]
        RBAC["三层 RBAC 裁决引擎<br/>Platform → Tenant → Project<br/>角色/显式Deny/Agent权限衰减"]
        Issuer["Ed25519 令牌签发中心<br/>/.well-known/jwks.json<br/>Session / Capability / Sandbox JWT"]
        Sync["治理编排器 & 撤权广播<br/>PG Outbox + 5min 漂移对账<br/>Bifrost Proxy & VK 同步引擎"]
        Audit["统一不可变审计中心<br/>控制面变更 Diff + 下游审计汇聚"]
        PG[("PostgreSQL 16<br/>15 张核心表 + 月分区审计")]
        RD[("Redis 7<br/>authz_epoch / jti 黑名单 / 登录防爆破")]
    end

    subgraph Services["四大受控下辖服务（零自建用户/RBAC，只认控制面裁决）"]
        AP["agent-platform<br/>(hub-server :3100)<br/>沙箱调度与会话代理"]
        FB["filebase<br/>(filebase-server)<br/>项目文件与 Collabora WOPI"]
        MM["mem0 / viking-bridge<br/>(OpenViking PG+S3)<br/>三域共享记忆引擎"]
        BF["本机 Bifrost OSS v2.9.1<br/>:15000(锁回环管理面)<br/>:8088(数据面 LLM + MCP)"]
    end

    Web & DSH -->|"1. 登录 / 换票 / 管理"| AuthN
    AuthN --> RBAC --> Issuer
    RBAC --> PG & RD
    Sync --> PG & RD
    Audit --> PG

    Web & DSH -->|"2a. Session JWT"| AP
    Web & DSH -->|"2b. Filebase Capability JWT"| FB
    Web & DSH -->|"2c. Memory Capability JWT"| MM
    DSH -->|"2d. 个人隔离 Virtual Key"| BF

    AP -->|"Trusted 申请沙箱票 & 隔离 VK"| Issuer
    SB -->|"Bearer SANDBOX_JWT"| AP
    SB -->|"Bearer Filebase Cap JWT"| FB
    SB -->|"Bearer Memory Cap JWT"| MM
    SB -->|"Bearer 隔离 Virtual Key"| BF

    Sync -->|"秒级撤权 / 沙箱强制暂停"| AP
    Sync -->|"POST /internal/tokens/revoke"| FB
    Sync -->|"POST /internal/auth/revoke"| MM
    Sync -->|"RBAC 代理 :15000 + 同步 Customer/Team/VK"| BF

    AP & FB & MM -.->|"公钥验签 /.well-known/jwks.json"| Issuer
    AP & FB & MM -.->|"结构化审计回流"| Audit
```

### 3.2 五方职责边界矩阵（铁律：谁管什么、绝对不管什么）

| 能力域 | `control-plane`（总控） | `agent-platform`（沙箱） | `filebase`（文件） | `mem0`（记忆） | `bifrost`（模型/MCP） |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **用户账号、登录（本地 + SSO）、MFA、PAT** | **唯一负责** | 不做 | 不做 | 不做 | 不做 |
| **租户（Tenant）与项目（Project）目录真源** | **唯一负责** | 消费 ID | 消费 ID | 消费 ID | 映射为 Customer/Team |
| **角色定义、成员授权、权限矩阵裁决** | **唯一负责** | 不做（只验票） | 不做（只验票） | 不做（只验票） | 不做（只执行 VK 策略） |
| **令牌签发（JWKS）与秒级撤权广播** | **唯一负责** | 验签 + 查撤权 | 验签 + 查 Redis | 验签 + 查 Redis | 实时启停/更新 VK |
| **沙箱生命周期、双轨调度、终端/WS 代理** | 不做 | **核心负责** | 不做 | 不做 | 不做 |
| **文件存储、版本、WOPI 协同、GPU 解析** | 不做 | 不做 | **核心负责** | 不做 | 不做 |
| **三层记忆检索、精排、抽取队列、提案表** | 不做 | 不做 | 不做 | **核心负责** | 不做 |
| **上游 LLM 密钥托管、模型路由、MCP OAuth 代理** | RBAC 管理入口与策略源 | 不做 | 不做 | 不做 | **核心负责（数据面）** |
| **审计日志** | **全平台审计总汇 + Diff** | 上报沙箱/会话审计 | 本地只追加 + 回流 | 本地只追加 + 回流 | 保留推理日志 + 管理操作由总控审计 |

> **一句话红线**：以后任何下辖服务里**禁止出现** `users`、`roles`、`permissions`、`user_passwords` 表；任何管理操作都必须经过控制面签发的权限凭证，绝不允许绕过控制面直连底层特权端口。

---

## 4. 四大核心运行机制（如何既安全又不拖慢业务？）

很多人担心：「所有权限都收口到控制面，那业务服务每次请求都要查一次控制面，岂不是慢死、控制面一挂全网跟着瘫？」

本方案采用业界最成熟的 **「非对称短效门票 + 版本号秒级撤权 + Outbox 异步同步」** 组合拳，完美解决性能与高可用矛盾：

### 机制 1：验签不查库，毫秒级本地放行（Ed25519 JWKS）
- 控制面通过 `GET /.well-known/jwks.json` 暴露当前与上一代的 **Ed25519 公钥**（支持无感轮换）。
- 下辖服务（`agent-platform`、`filebase`、`mem0`）把公钥缓存在本地内存里，收到请求时**0 网络往返、不到 0.1ms 完成本地验签**，直接从 JWT 里读出 `tenant_id`、`actor_id`、`allowed_projects`、`perms / caps`、`dlp` 等裁决结果。
- 即使控制面短暂重启维护，已签发的短效门票在有效期内依然平滑运行，业务面无感知。

### 机制 2：防越权与秒级封禁（`authz_epoch` + `jti` 黑名单）
那如果管理员刚刚把张三拉黑、或者收回了他的某个项目权限，怎么不让他的旧门票继续有效 15 分钟？
- **两道保险**：
  1. **主动广播撤权**：管理员在控制面修改权限/冻结账号时，事务内写入 `outbox_events`，Worker 在 **< 500ms** 内并发推送撤权通知给 `filebase`（`POST /internal/tokens/revoke`）、`mem0`（`POST /internal/auth/revoke`）、`agent-platform`（`POST /internal/auth/revoke`）和 `bifrost`（立即置 `is_active: false`）。
  2. **极轻状态校验**：下游收到撤权通知后，仅在本地 Redis 记一条 `revoke:actor:{actor_id} = <unix_ts>`（或共享控制面只读 Redis 的 `authz_epoch`）。每次验签时多做一次 **0.2ms 内存/Redis 时间戳比对**（`token.iat < revoked_at` 立刻 `401`），彻底解决「JWT 难吊销」的经典顽疾。

### 机制 3：身份类型严格分离（人、服务、Agent 各走各的通道）

| 令牌类型 | `typ` 标识 | 颁发对象 | 默认 TTL | 核心用途与限制 |
| :--- | :--- | :--- | :---: | :--- |
| **用户会话访问票** | `cp.access` | 浏览器 SPA / 管理台 | 15 分钟（配合 7 天 Refresh Token 轮换） | 访问控制面 API、各业务管理台 API |
| **Filebase 能力门票** | `cp.cap.filebase` | DSH 浏览器 / 沙箱 MCP / WOPI | 15 分钟（WOPI 编辑 45 分钟） | 严格锁定 `allowed_projects` + 7 项 `caps` + `dlp` 水印 |
| **Memory 能力门票** | `cp.cap.memory` | 沙箱 / DSH Mnemon / 记忆管理台 | 15 分钟（沙箱内随租约自动续签） | 严格锁定 `workspace_id` + 三域读写/审批能力 |
| **Sandbox 运行时票** | `cp.sandbox` | 云端沙箱 Pod（替代旧 `SANDBOX_JWT`） | 6 小时（唤醒时自动重签） | 严格锁定 `owner_user_id`、`sandbox_id`、`session_id`、衰减后的权限集 |
| **个人访问令牌（PAT）** | `cp_pat_...`（不透明） | 本地 CLI（`dsh` / 脚本 / CI） | 1~90 天（可随时单把吊销） | 仅存 SHA-256 哈希，绑定明确权限子集与租户范围，换取短效 JWT |
| **内网 Trusted 调用** | `X-Service-Key` + mTLS | 控制面 ↔ 下辖服务后端 | 定期轮换 | 仅允许内网私有网桥，反向代理入口强制剥离外部伪造头 |

### 机制 4：Bifrost 异步编排与漂移自愈（Outbox + Reconciler）
- Bifrost 的虚拟钥匙（Virtual Key）不是临场才现算的：你在控制面改了某个角色的「允许模型」「允许 MCP 工具」「月度预算」或新增了项目成员，控制面会通过 **Outbox 队列**自动调 Bifrost Governance REST API 同步过去。
- 万一当时本机 Bifrost 正在升级重启？没关系，Outbox 自动指数退避重试，外加每 **5 分钟一次的漂移对账（Reconciler）**，保证 Bifrost 里的配置永远和控制面的 RBAC 规则 100% 对齐。

---

## 5. 技术栈与 Monorepo 目录规划

完全延续团队 `agent-hub`、`filebase`、`viking-bridge` 与 `design-spec` 的全栈同构原则：**能走 Rust 就走 Rust，前端纯静态零 Node BFF**。

### 5.1 核心技术栈

| 层次 | 选型 | 理由（大白话） |
| :--- | :--- | :--- |
| **后端框架** | **Rust**（MSRV `1.88+` · `axum 0.8` + `tokio` + `tower-http`） | 单二进制镜像 ~25 MiB，常驻内存 ~30 MiB，高并发验签零 GC 抖动，与另外 3 个 Rust 服务代码/Crate 无缝复用 |
| **密码与加密** | `argon2`（Argon2id）· `ed25519-dalek` / `jsonwebtoken` · `aes-gcm`（AES-256-GCM）· `totp-rs` | 密码抗 GPU 破解；令牌非对称签发；Bifrost VK 与外部 IdP 密钥信封加密落库 |
| **外部 SSO** | `openidconnect`（OIDC/PKCE）· `oauth2` · `ldap3`（LDAP/AD） | 原生支持企业飞书/钉钉/Keycloak/GitHub/AD 域联合登录，断网时可纯本地运行 |
| **数据与缓存** | **PostgreSQL 16**（`sqlx` 编译期 SQL 校验）+ **Redis 7**（`deadpool-redis`） | 15 张清晰表 + 月分区不可变审计；Redis 管登录限流、`authz_epoch` 与 `jti` 吊销 |
| **API 契约** | `utoipa`（自动导出 OpenAPI 3.1）+ `openapi-typescript` | 后端改字段，前端类型自动同步，零手写漂移 |
| **前端管理台** | **React 19 + TS 5.8 + Vite 6 + Tailwind v4 + Radix UI + TanStack Query**（`rust-embed` 内嵌单镜像） | 100% 遵循 `design-spec` `--ah-*` 语义 Token、Light/Dark 双主题、紧凑 RBAC 矩阵、DiffViewer 审计，零 Node 运行时 |

### 5.2 推荐 `control-plane` Monorepo 目录结构

```text
control-plane/
├── Cargo.toml                          # Rust Workspace 根配置 (MSRV 1.88+)
├── crates/
│   ├── cp-core/                        # 领域模型、三层 RBAC 裁决引擎、权限枚举、错误码
│   ├── cp-crypto/                      # Ed25519 JWKS 签发/轮换、Argon2id、TOTP、AES-256-GCM 密钥信封
│   ├── cp-auth-sdk/                    # ⭐ 给下游 Rust 服务直接复用的轻量验签/撤权中间件 Crate！
│   ├── cp-idp/                         # 本地登录 + OIDC/OAuth2/LDAP 联合登录与群组映射
│   ├── cp-connectors/                  # 四大下辖服务适配器（agent-platform / filebase / mem0 / bifrost）
│   ├── cp-server/                      # axum 主入口：AuthN / IAM / RBAC / Token Mint / Bifrost Admin Proxy / Audit / SPA
│   └── cp-worker/                      # Outbox 消费者：秒级撤权广播、Bifrost VK 同步、5min 漂移对账、审计归档
├── packages/
│   └── cp-auth-sdk-ts/                 # ⭐ 给 TS 服务（agent-platform apps/hub & DSH 插件）复用的轻量验签 SDK
├── migrations/                         # sqlx PG 迁移（0001_init.sql = 15 张核心表，见文档 02）
├── web/                                # React 19 统一管理台 SPA（100% 遵循 design-spec --ah-* 规范）
├── deploy/
│   ├── docker-compose/                 # 单机 Docker Compose（control-plane + PG + Redis + Caddy 入口）
│   └── helm/control-plane/             # K8s / ACK 生产 Helm Chart（预留多副本 HA）
└── docs/                               # 本架构设计文档集 + 交互式 architecture-report.html
```

> **特别亮点：`cp-auth-sdk`（Rust）与 `cp-auth-sdk-ts`（TypeScript）**
> 控制面顺手把「JWKS 拉取与本地缓存 + 验签 + Redis 撤权比对 + Trusted 头解析 + 权限断言宏/中间件」封成两个 300 行以内的超轻 SDK。这样改造 `agent-platform`、`filebase`、`mem0` 时，每个服务只需加几行依赖代码就能**彻底接管 RBAC**，杜绝各写各的校验 Bug！
