# User Control Plane（基准用户控制面）架构设计定稿

> **30 秒大白话版**：你手上有 **4 套独立服务**——跑沙箱的 `agent-platform`、管项目文件的 `filebase`、管长期记忆的 `mem0`（OpenViking / `viking-bridge`）、以及管大模型与 MCP 工具的本机 `bifrost`。以前它们要么没有用户角色体系、要么大家共用一把超级钥匙。**`control-plane` 就是这 4 套服务的「总人事部 + 统一门禁卡中心 + 权限总闸」**：以后所有的账号、登录、角色、授权、限额、封禁，全部由这里**唯一拍板**；4 个业务服务只管安心干好自己的专业活，不再各自维护用户表和权限逻辑。

---

## 为什么必须建这个控制面？（现状 4 大痛点）

| 下辖服务 | 调研到的真实代码/现网现状 | 不接管会出什么问题？ | 接管后变成什么样？ |
| :--- | :--- | :--- | :--- |
| **`agent-hub`**<br>（Rust `hub-server` + React `hub-console`） | 历史版本只有 `AUTH_DEV_TOKEN` 或扁平的 `UserJwt(sub, tenantId)`，**零用户表、零角色、零工作区 ACL**；所有沙箱共用一把静态 `AGENT_GATEWAY_SANDBOX_KEY`（早期 TS 原型 `agent-platform/apps/hub` 已按 v1.1 共识 D 废弃） | 租户内任意人都能删别人的会话、看运维总览；任一沙箱被注入即可滥用全局大模型额度 | 完全交出登录与 RBAC；只认控制面非对称公钥签发的令牌；每个沙箱动态拿到 **6h 沙箱票 + LLM/MCP 双隔离 Virtual Key**（Phase 2 切入 Zero-Secret 出站网关） |
| **`filebase`**<br>（Rust 纯引擎存储空间） | 架构已定位为「纯引擎 SSOT」，明确砍掉用户/角色表，等待上层控制面发 **Trusted 头** 与 **短效 Capability JWT** | 缺少上层签发者与项目成员真源，无法真正落地项目级读写、下载水印 DLP 与撤权秒踢 | 无缝对接：控制面按角色实时签发带 `allowed_projects`、`7 项原子能力`、`DLP 水印` 的短效门票，撤权 1 秒内通知 Redis 拉黑 |
| **`mem0`**<br>（`viking-bridge` + OpenViking） | 已规划 `AUTH_MODE=gateway` 模式和 `personal / workspace / team` 三层记忆，但权限只有粗糙的 `role == "admin"` 开关 | 谁能直接写团队记忆、谁能审批提案、谁能看别人工作区记忆，缺少细粒度角色管控与统一审计 | 控制面统一裁决三层记忆读写删、提案审批、Seed 灌库与检索调试权限，彻底收口管理台与沙箱入口 |
| **本机 `bifrost`**<br>（Maxim Bifrost OSS `v2.9.1`） | 开源版**原生无用户/RBAC/SSO**（属商业版功能）；`:15000` 只有单一超管账密；数据面 `:8088` 目前仅有 4 把手工创建的 Virtual Key | 给团队开权限只能共享超管密码；无法按角色限制「谁能用哪些模型」「谁能调哪些 MCP 工具（Notion/Vercel/Cloudflare 等）」和独立预算 | **双平面全接管**：`:15000` 锁死内网回环，由控制面按 RBAC 分权代理管理；数据面自动把租户/项目/用户同步为独立的 `Customer → Team → Virtual Key` |

---

## 核心定位与架构一览

```text
                    ┌─────────────────────────────────────────────────────┐
                    │       User Control Plane (基准用户控制面 · 唯一真源)   │
                    │  本地账号 + OIDC/OAuth2/LDAP SSO │ 三层 RBAC 引擎     │
                    │  Ed25519 非对称签票中心 │ 秒级撤权广播 │ 统一审计中心  │
                    └───────┬──────────────┬──────────────┬───────────────┘
                            │              │              │
       ┌────────────────────┤              │              ├────────────────────┐
       ▼                    ▼              ▼              ▼                    ▼
┌─────────────┐      ┌────────────┐ ┌────────────┐ ┌─────────────┐     ┌──────────────┐
│agent-platform│      │  filebase  │ │    mem0    │ │   bifrost   │     │ 未来扩展服务  │
│  沙箱与会话  │      │ 文件与产物  │ │  共享记忆   │ │ 模型与 MCP  │     │ (如 dashboard)│
│ 验 Ed25519  │      │ Capability │ │  Gateway   │ │ 管理面代理  │     │ 标准 OIDC /  │
│ 动态下发 VK │      │ JWT+秒级吊销│ │ 3域精细权限 │ │ +VK自动同步 │     │ Capability   │
└─────────────┘      └────────────┘ └────────────┘ └─────────────┘     └──────────────┘
```

---

## 已锁定核心架构决策（ADR-001 ~ ADR-008）

| 编号 | 决策主题 | 拍板结论（大白话） | 为什么这么选？ |
| :--- | :--- | :--- | :--- |
| **ADR-001** | 控制面唯一真源边界 | **所有账号、登录、角色、授权、项目成员、审计汇总全部收口到 `control-plane`**，4 个下辖服务零自建用户/RBAC 表 | 彻底杜绝「5 套账号密码」「改一次权限要改 4 个库」「离职漏封一个系统」的灾难 |
| **ADR-002** | 登录认证模式（AuthN） | **内建本地账号（Argon2id + TOTP MFA + PAT）+ 标准 OIDC/OAuth2/LDAP 联合登录** | 离线单机断网环境开箱即用；进企业内网后可直接挂飞书/钉钉/Keycloak/AD 域单点登录 |
| **ADR-003** | 三层统一作用域模型 | **`Platform`（全局）→ `Tenant`（租户/公司）→ `Project / Workspace`（项目空间）** | 一套项目 ID 同时对齐 `agent-platform` 工作区、`filebase` 项目、`mem0` 工作区记忆、`bifrost` Team，概念零分裂 |
| **ADR-004** | 非对称签发 + 双模式鉴权 | **全面升级为 Ed25519（JWKS 公钥验签）**，区分用户会话票、下辖短效 Capability 门票、PAT/服务账号与内网 Trusted 头 | 告别共享 HS256 密钥：控制面独占私钥「钢印」，下游只有公钥「验钞机」，单点沦陷无法伪造全网令牌 |
| **ADR-005** | Agent 权限衰减铁律 | **沙箱与 Agent 绝不拥有独立超权**：`Agent 实际权限 = 主人权限 ∩ 项目权限 ∩ 会话挂载白名单` | 即使沙箱内 Agent 遭遇 Prompt Injection（提示词注入），也绝对跨不出当前项目与主人授权上限 |
| **ADR-006** | Bifrost 双平面全接管 | **锁死 `:15000` 仅本机回环访问**，由控制面按 RBAC 封装管理面；数据面通过 **Outbox + 周期对账** 自动管理 `Customer → Team → Virtual Key` | 绕开 Bifrost OSS 无商业版 RBAC 的限制，用开源原生治理 API 实现真正的分人/分项目模型白名单、MCP 工具白名单、预算与限流 |
| **ADR-007** | 秒级撤权与最终一致 | **Redis `authz_epoch` 版本号 + Transactional Outbox 实时广播吊销 + 5 分钟漂移对账** | 管理员点击「冻结/撤权」，1 秒内阻断新旧请求并禁用 Bifrost VK；即使下游短时宕机，恢复后自动补齐绝不漏网 |
| **ADR-008** | 技术栈与视觉规范 | 后端 **Rust（`axum 0.8` + `sqlx` + PG 16 + Redis 7）**；前端 **React 19 纯静态 SPA（`rust-embed` 单镜像）**，100% 遵循 `design-spec` `--ah-*` 双主题规范 | 与 `agent-hub`、`filebase`、`viking-bridge` 全栈同构（内存 < 50 MiB），前后台视觉与 `dsh` 工作台零割裂 |

---

## 文档阅读指南（按顺序看，零门槛）

| 序号 | 文档 | 看什么？适合谁看？ |
| :---: | :--- | :--- |
| **01** | [01-architecture.md](./docs/01-architecture.md) | **总体架构与设计哲学**：大白话术语词典、现状痛点拆解、五方职责边界矩阵、签票与撤权核心机制、技术栈与仓库目录 |
| **02** | [02-rbac-data-model.md](./docs/02-rbac-data-model.md) | **统一 RBAC 模型与数据库 DDL**：三层作用域映射、7 个预置基准角色对照表、5 大域完整权限清单、15 张 PG 表建表 SQL、5 步权限裁决公式 |
| **03** | [03-service-integrations.md](./docs/03-service-integrations.md) | **四大下辖服务接管契约**：先用「张三的一天」全链路故事串懂全局，再逐一给出 `agent-platform`、`filebase`、`mem0`、本机 `bifrost` 的精确对接协议与改造清单 |
| **04** | [04-security-console-deployment-roadmap.md](./docs/04-security-console-deployment-roadmap.md) | **安全防线、管理台、部署与演进**：8 道安全底线、遵循 `design-spec` 的管理台页面设计、单机多运行态组网、无痛平滑迁移方案、M0→M4 排期与风险表 |
| **05** | [05-downstream-refactoring-and-control-loops.md](./docs/05-downstream-refactoring-and-control-loops.md) | **下层系统改造规划与 5 大控制闭环**：精确到文件/函数/配置的 Before→After 改造表（含不动清单）+ 改完后控制面如何靠 5 大抓手遥控下级、8 大日常操作反应表与故障兜底策略 |
| **06** | [06-ddd-domain-model-and-code-plan.md](./docs/06-ddd-domain-model-and-code-plan.md) | **DDD 领域模型与工程编码蓝图**：6 大限界上下文地图、13 个聚合根 + 2 个子实体类图与业务铁律（Invariants）、15 表独占归属、跨聚合 Outbox 一致性与 Rust 8-Crate 分层编码计划 |
| **交接** | [HANDOFF.md](./docs/HANDOFF.md) | **⭐ 跨项目标准交接与分发包（v1.0 冻结契约）**：含全局冻结接口契约 + 可直接剪裁发给 `agent-platform` / `filebase` / `mem0` / `bifrost` / `design-spec` 的 5 张自包含任务卡与 DoD 验收项 |
| **HTML** | [architecture-report.html](./docs/architecture-report.html) | **交互式架构评审报告（推荐先打开）**：离线浏览器直开，支持 Light/Dark 切换、**角色权限四服务模拟器**、**「张三的一天」步进演示**与**控制闭环操作演练台** |

---

---

## 快速开始（Quick Start）

### 1. 本地源码构建与测试（Rust 1.88+ / Node 20+）

```bash
# 构建嵌入式 React 19 管理台（输出到 web/dist，由 cp-server 通过 rust-embed 打包）
cd web && pnpm install --frozen-lockfile && pnpm build && cd ..

# 运行全量测试（8 个 Rust Crate：领域单测 + 加密单测 + 6 幕跨服务 E2E）
cargo test --workspace

# 编译发布版二进制（cp-server 含内嵌 Console UI + cp-ctl 运维工具）
cargo build --release --bin cp-server --bin cp-ctl
```

### 2. Docker Compose 一键拉起（PostgreSQL 16 + Redis 7 + Control Plane）

```bash
cp deploy/docker-compose/.env.example deploy/docker-compose/.env
# 按需修改 CP_MASTER_KEK / CP_SERVICE_KEYS / BIFROST_* 等密钥
docker compose -f deploy/docker-compose/docker-compose.yml up -d --build
```

启动后访问 `http://127.0.0.1:8400` 即可进入统一管理台，健康探针与公钥端点：
- `GET /healthz` / `GET /readyz`
- `GET /.well-known/jwks.json`（Ed25519 公钥集）
- `POST /internal/v1/tokens/mint-sandbox-bundle`（沙箱最小权限票据束）
- `GET /internal/v1/egress/resolve`（Phase 2 Zero-Secret Caddy `forward_auth` 网关鉴权）

### 3. 工程目录结构（Rust 8-Crate DDD 分层 + React SPA）

| 目录 | 职责 |
| :--- | :--- |
| `crates/cp-domain` | 纯领域模型：6 大限界上下文、13 聚合根、5 步 RBAC 裁决引擎、ADR-005 权限衰减器、防自锁守卫 |
| `crates/cp-crypto` | Ed25519 JWKS 签验、AES-256-GCM 密库、Argon2id 密码哈希、TOTP MFA、审计脱敏器 |
| `crates/cp-app` | 应用服务编排：认证会话（Refresh 轮换防重放）、IAM 编排、三类令牌签发、Egress 裁决 |
| `crates/cp-infra-pg` | PostgreSQL 16 仓储实现（15 表 + 月分区审计表）与共享 Redis 撤权缓存（Consensus C） |
| `crates/cp-connectors` | 下游连接器：Bifrost OSS v2.9.1 会话/治理/MCP OAuth 代理、Filebase/Agent-Hub/Mem0 推送客户端、OIDC/LDAP |
| `crates/cp-worker` | 事务发件箱（Outbox）异步投递、4 路撤权扇出与 5 分钟 Bifrost 漂移对账 |
| `crates/cp-auth-sdk` | 下游零依赖 Rust 鉴权 SDK（`standalone \| dual \| jwks` 切换 + Redis 亚秒撤权） |
| `crates/cp-server` | `axum 0.8` HTTP 服务、内嵌管理台 SPA 托管、`cp-ctl` 运维 CLI |
| `web/` | React 19 + TypeScript 统一管理台（遵循 Kijun `--ah-*` Light/Dark 双主题规范） |
| `deploy/` | Docker Compose、Helm Chart、Caddyfile 与 Bifrost `:15000` 锁死补丁、离线打包/备份脚本 |

---

## 关联开源仓库

- **`agent-hub`**：[Xeonice/agent-hub](https://github.com/Xeonice/agent-hub)（[hub-server](https://github.com/Xeonice/hub-server) + [hub-console](https://github.com/Xeonice/hub-console)）
- **`filebase`**：[Xeonice/filebase](https://github.com/Xeonice/filebase)（Rust 纯引擎产物空间 + Capability JWT + Collabora WOPI）
- **`agent-gateway`**：[Xeonice/agent-gateway](https://github.com/Xeonice/agent-gateway)（Maxim Bifrost OSS `v2.9.1` + Caddy 四平面隔离）
- **`kijun`**：[Xeonice/kijun](https://github.com/Xeonice/kijun)（`--ah-*` W3C DTCG 2025.10 设计规范）

---

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
