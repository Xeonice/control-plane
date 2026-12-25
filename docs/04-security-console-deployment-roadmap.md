# 04. 安全防线、统一管理台、部署拓扑与平滑演进路线

> **30 秒看懂本章**：
> 权限控制面是整套系统的「命门」，不仅要能用，更要**抗打、好用、能平滑上线不炸现有环境**。
> 本章用最直白的话讲清 4 件事：① **8 道硬核安全防线**怎么防盗号/防提示词注入/防泄密；② **统一管理台**怎么长成和 `dsh` 一模一样的高级工程风（100% 遵循 `design-spec`）；③ **怎么在当前 Mac mini（`launchd` + Docker Compose + Colima k3s 混合部署）里干净落地**；④ **怎么分 4 步零停机迁移，不弄坏现有的 4 把 Bifrost 钥匙和运行中沙箱**。

---

## 1. 八道核心安全防线（攻击怎么来，我们怎么挡）

| # | 常见攻击或事故 | 大白话防守招式 | 工程落地硬指标 |
| :-: | :--- | :--- | :--- |
| **1** | 暴力猜密码 / 撞库 | 密码加盐慢哈希，输错 5 次就锁 15 分钟 | **Argon2id**（64 MiB / 3 iter）；仅统计「登录提交失败」，不统计未登录触发的 401，避免误锁 |
| **2** | 浏览器会话令牌被偷 | 短期通行证 + 一次性换票链，一发现重放立刻整串作废 | Access JWT 15 分钟；Refresh Token 存 `HttpOnly + SameSite=Lax` Cookie 且每次刷新必轮换；**旧票重放立即吊销整个 `token_family_id`** |
| **3** | 某台业务服务被攻破想伪造管理员身份 | 总控独占私钥“钢印”，下游只有公钥“验钞机” | **Ed25519（EdDSA）JWKS** 非对称签名 + `kid` 定期无感轮换；私钥仅在控制面 AES-256-GCM 加密存库 |
| **4** | 外部黑客伪造 `X-Service-Key` / `X-Actor-Id` | 园区大门保安强制扒掉外来者自戴的假工作牌 | Caddy / Ingress 对外入口**无条件剥离**所有 `X-Service-Key`、`X-Tenant-Id`、`X-Actor-Id`、`X-Memory-Perms` 头；内网接口仅监听私有网桥 |
| **5** | 沙箱遭遇 Prompt Injection 跨项目窃密 | 给沙箱套“权限紧箍咒”，绝不允许它越过主人或跨项目 | **权限衰减交集**：门票锁死 `allowed_projects`、`workspace_id`、`caps`、`dlp`；沙箱永不颁发 `cp.*` 与 `bifrost.admin.*` |
| **6** | 员工离职或密钥泄露，旧票还有十几分钟才过期 | 拉黑总闸 + 4 路并发紧急广播，1 秒全网断电 | `authz_epoch + 1` 写库并推 Redis；Outbox **< 500ms** 并发吊销 `filebase`/`mem0`/`agent-platform`（含暂停沙箱）+ Bifrost VK 置 `is_active: false` |
| **7** | 数据库泄露导致 Bifrost VK 或 SSO 密钥暴露 | 库里全是密文，没主密钥就是一堆乱码 | Ed25519 私钥、Bifrost VK、IdP Secret、TOTP 种子全部 **AES-256-GCM 信封加密**；管理台和审计日志永久脱敏不回显 |
| **8** | 内鬼偷偷改完权限后删审计日志毁灭证据 | 审计表只准记新账，连程序自己都删不掉旧账 | PostgreSQL 按月分区 `audit_events`，控制面数据库账号**仅授 `INSERT` / `SELECT`**，物理回收 `UPDATE` / `DELETE` / `TRUNCATE` |

---

## 2. 统一管理台设计（100% 遵循 `design-spec` 规范）

> 核对基准：`kijun` (`design-spec`) 的 `DESIGN.md` 与 `docs/06-admin-console-patterns.md`。

为了不出现“前台 `dsh` 精致克制、后台管理却像拼凑的传统老系统”的割裂感，控制面管理台（React 19 纯静态 SPA，通过 `rust-embed` 打进 `cp-server` 单二进制）**100% 强制遵循团队 `--ah-*` 设计宪法**：

### 2.1 视觉与交互硬约束
- **同源 Token 与双主题**：直接复用 `--ah-bg-canvas`（Light `#F8F9FB` / Dark `#0D0F12`，禁用纯黑）、`--ah-bg-surface`（`#FFFFFF` / `#14171C`）、高对比无彩主按钮 `--ah-action-primary-bg`，**与 `dsh` 共享 `ah-theme-preference` 主题偏好键**，跨应用跳转零闪屏、零换肤感。
- **身份与环境徽标**：48px Topbar 左侧展示 `Agent Harness · Control Plane` + **应用切换器（App Switcher）**（一键直达 `dsh` 工作台、`agent-platform` 沙箱台、`filebase` 资料库、`mem0` 记忆台），右侧展示克制的 `PROD`（danger 描边）或 `DEV` 徽标。
- **高危操作防呆**：删除租户、冻结活跃账号、吊销生产 Virtual Key、修改 Bifrost 上游厂商 Key、修改企业 SSO 配置等 L2 操作，**一律采用 Type-to-Confirm**（展示精准影响范围，如“将暂停 2 台运行中沙箱并停用 3 把 Bifrost VK”，手动输入目标名称后解锁危险按钮）。
- **无权限态友好**：页面级无权展示标准 `403` 与申请角色提示；按钮级无权默认 `disabled` + Tooltip 明确提示“需要 `Tenant Admin` 权限”，而不是点完再弹报错。

### 2.2 7 大核心功能模块导航

| 侧栏模块 | 大白话用途 | 核心页面与特色组件 |
| :--- | :--- | :--- |
| **1. 概览大盘** | 一眼看清整套系统的身份、权限与同步健康 | 活跃用户/租户/项目 KPI（`tabular-nums`）、4 大下辖服务连通性与 Bifrost 同步状态灯、待处理告警（Outbox 死信 / 漂移项） |
| **2. 租户与项目空间** | 管公司和项目，建一次同步四端 | 租户/项目 CRUD 列表（URL Query 同步筛选）、项目详情 5 标准 Tab（概览 / 服务开通状态 / 成员授权 / 默认策略与 DLP / 审计） |
| **3. 账号与企业 SSO** | 管人、管服务账号、接飞书/钉钉/OIDC/LDAP | 人类用户与服务账号分栏、一键冻结/踢下线、MFA 状态、外部 IdP 配置向导（`Stepper`）与群组自动映射规则 |
| **4. 角色与权限矩阵** | 配角色、一眼查清“某人到底能干嘛” | `compact` 紧凑 **RBAC 权限矩阵（`PermissionMatrix`）** + ⭐ **「权限模拟检查器（RBAC Simulator）」**：选任意用户 + 任意项目，右侧直接列出他在 4 个服务里的最终生效权限、命中的 Allow/Deny 规则和将签发的 JWT/VK 预览 |
| **5. 策略模板中心** | 统一管模型白名单、MCP 白名单、预算与水印 | 可视化编辑 Bifrost 允许模型/MCP 工具勾选表、月度预算与 RPM/TPM 限流、Filebase DLP（禁下载/水印模板）与沙箱并发上限 |
| **6. Bifrost 网关治理** | 收口 `:15000` 后的安全分权网关后台 | 上游 Provider 与密钥管理、MCP Server 注册与 OAuth 审核队列（Master-Detail 分栏）、模型路由规则、受管 VK 同步状态与「一键漂移对账」、按租户隔离的调用日志与成本核算 |
| **7. 统一审计与个人自服务** | 查谁改了什么、员工自助管自己的钥匙 | 跨 5 服务统一审计日志表（点击展开标准 `DiffViewer` 看变更前后对比 + 异步导出）；「我的凭证」页让员工自助生成/吊销 PAT、查看个人 CLI Bifrost VK 用量与一键轮换 |

---

## 3. 部署架构拓扑（精准适配本机混合运行态 + 预留全云端 K8s）

我们核对了本机 Mac mini 的真实运行现状——你的服务目前横跨 **3 种运行形态**：
1. **macOS 原生 `launchd`**：`bifrost-http`（`127.0.0.1:8080`）+ Caddy（`:8088`/`:15000`/`:15020`/`:15021`）+ `cloudflared`
2. **Docker Compose**：`filebase` 栈（6 核心 + 2 GPU Runner）+ **新增 `control-plane` 栈**
3. **Colima k3s 集群**：`agent-platform-hub`（`:3100`）+ `hub-console`（`:3200`）+ `agent-platform-memory-engine`（OpenViking）+ OpenKruise 沙箱池

### 3.1 单机混合协同组网图

```mermaid
flowchart TB
    Browser["用户浏览器 / DSH / 本地 CLI"] -->|"唯一 HTTPS/HTTP 统一入口"| Edge["宿主机 Caddy 统一反代"]

    subgraph CPStack["control-plane 栈 (Docker Compose · 私有网桥)"]
        CPAPI["cp-server (Rust · :8400)<br/>AuthN / RBAC / JWKS / Bifrost Proxy / SPA"]
        CPWK["cp-worker (Rust)<br/>Outbox 广播 / Bifrost 同步 / 5min 对账"]
        CPPG[("PostgreSQL 16<br/>15 表 + 月分区审计")]
        CPRD[("Redis 7<br/>authz_epoch / 防爆破 / 会话缓存")]
        CPAPI --> CPPG & CPRD
        CPWK --> CPPG & CPRD
    end

    subgraph NativeMac["macOS 原生 launchd (agent-gateway)"]
        BFCaddy["Bifrost Caddy<br/>:8088 (数据面保留)<br/>127.0.0.1:15000 (⭐ 锁死仅本机!)"]
        BFHTTP["bifrost-http v2.9.1<br/>(127.0.0.1:8080)"]
        BFCaddy --> BFHTTP
    end

    subgraph FBStack["filebase 栈 (Docker Compose)"]
        FB["filebase-server + worker<br/>(验 Ed25519 JWKS + /internal/tokens/revoke)"]
    end

    subgraph K3s["Colima k3s 集群 (agent-platform + mem0)"]
        AP["agent-platform-hub (:3100)<br/>(验 Ed25519 JWKS + 动态申领三件套)"]
        MM["viking-bridge / OpenViking<br/>(验 Ed25519 JWKS + 3 域权限)"]
        SB["OpenKruise Sandboxes<br/>(仅出站 :3100 与 :8088)"]
        SB --> AP
        SB -.->|"持隔离 Virtual Key"| BFCaddy
    end

    Edge -->|"/auth /admin /.well-known /api/v1/*"| CPAPI
    Edge -->|"/hub/*"| AP
    Edge -->|"/filebase/*"| FB
    Edge -->|"/memory/*"| MM
    Edge -->|":8088 (LLM/MCP 数据面)"| BFCaddy

    CPAPI & CPWK -->|"host.docker.internal:15000<br/>(仅本机回环/内网直达)"| BFCaddy
    CPWK -->|"撤权广播 / Trusted 同步"| AP & FB & MM
    AP & FB & MM -.->|"拉取 JWKS / 上报审计"| CPAPI
```

### 3.2 `control-plane` 容器与资源清单（单机 Docker Compose，总常驻 < 500 MiB）

| 容器 / 进程 | 镜像 / 运行方式 | 监听与暴露策略 | 职责（大白话） | 参考资源 |
| :--- | :--- | :--- | :--- | :---: |
| **`cp-server`** | Rust 静态单镜像（内嵌 React SPA，~25 MiB） | 仅绑定 `127.0.0.1:8400`、`192.168.5.2:8400` 与 `cp-internal` 网桥 | 前台总闸：登录/SSO、RBAC 裁决、签 Ed25519 票、Bifrost `:15000` 代理、托管管理台 SPA | 0.25 核 / ~40 MiB |
| **`cp-worker`** | 同镜像不同启动子命令（`cp-worker`） | **零暴露端口** | 后台工人：消费 `outbox_events`（4 路并发撤权 + Bifrost VK 同步）+ 每 5 分钟漂移对账 | 0.25 核 / ~30 MiB |
| **`cp-postgres`** | `postgres:16-alpine` | **禁止映射宿主机端口**，仅 `cp-net` 内部 `:5432` | 唯一真源账本：15 张核心表 + 月分区不可变审计（挂载 `cp_pg_data` 卷） | 0.5 核 / ~250 MiB |
| **`cp-redis`** | `redis:7-alpine` | **禁止映射宿主机端口**，仅 `cp-net` 内部 `:6379` | 临时高速记事本：`authz_epoch`、登录防爆破计数、短时缓存（挂载 `cp_redis_data` 卷） | 0.1 核 / ~64 MiB |
| **宿主机 Caddy** | 宿主机统一入口（或 Compose 反代） | 唯一对外端口 **`:443` / `:80`** | 园区大门保安：TLS 终结、统一域名路径分发、**强制剥离外部伪造头与拦截 `/internal/*`** | 0.1 核 / ~40 MiB |

### 3.3 端口规划、网络可达矩阵与防火墙白名单（照着配绝不留后门）

| 目标服务与端口 | 允许谁访问（白名单） | 明确禁止谁访问（红线） | 保护手段 |
| :--- | :--- | :--- | :--- |
| **宿主机 Caddy `:443`（或内网 `:80`）** | 浏览器 / DSH / CLI（经内网或 Tailscale） | — | 剥离外部 `X-Service-Key` / `X-Tenant-Id` / `X-Actor-Id`；所有 `/internal/*` 路径直接 `403` |
| **`cp-server :8400`** | 宿主机 Caddy、Docker `cp-internal`（`filebase`）、Colima k3s 经 `192.168.5.2:8400`（`agent-platform` / `mem0`） | 外部公网 / 未经反代的普通终端 / 云端沙箱 Pod | 仅绑定 `127.0.0.1` & `192.168.5.2`；`/internal/v1/*` 强校验各服务独立 `X-Service-Key` |
| **本机 Bifrost `:15000`（管理面）** | **仅限 `cp-server` 与 `cp-worker`**（经 `127.0.0.1:15000` / `192.168.5.2:15000`） | 浏览器、局域网其他机器、Tailscale、沙箱 Pod | Caddy 锁死回环/网桥 + 强校验 `X-CP-Bifrost-Bridge` 密钥头（缺头即 `403`） |
| **本机 Bifrost `:8088`（数据面）** | 云端沙箱 Pod、本地 CLI、记忆抽取服务 `svc-memory-engine` | 匿名无 Key 请求 | `enforce_auth_on_inference=1`，必须持控制面下发的隔离 Virtual Key；数据面禁止 `/api/*` |
| **`cp-postgres :5432` & `cp-redis :6379`** | **仅限 `cp-server` 与 `cp-worker`** | 宿主机、k3s、其他容器、外部网络 | Docker `internal: true` 私有网桥，零宿主机端口映射 |
| **下游 `/internal/*`（撤权/建项目口）** | **仅限 `cp-worker` / `cp-server`** | 外部浏览器、沙箱 Pod | 仅内网网桥可达 + 强校验对应服务的 `CP_SERVICE_KEY` |

> **关键确认（零改动放宽）**：Colima k3s 的 `trafficpolicy.yaml`（沙箱零东西向隔离）**一行都不用改**！沙箱依然只能出站访问 `hub-server:3100` 与 `agent-gateway:8088`，绝对摸不到控制面、摸不到 `:15000`、摸不到任何数据库。

### 3.4 首次启动自举（Bootstrap）与核心密钥托管

1. **首次拉起 4 步自动完成（无需手工插 SQL）**：
   - `docker compose up -d` 启动 `cp-postgres`、`cp-redis`、`cp-server`、`cp-worker`；
   - `cp-server` 自动幂等执行 `migrations/0001_init.sql`（15 张表 + 当月及下月审计分区）并写入 7 个内置系统角色；
   - 若 `signing_keys` 为空，自动生成第一代 **Ed25519 密钥对**（私钥用 `CP_MASTER_KEK` 加密入库，公钥自动发布到 `/.well-known/jwks.json`）；
   - 若 `principals` 无平台超管，自动创建默认超管账号并在 **stdout 仅打印一次 16 位随机初始密码**（不写日志文件），首次登录强制改密并引导绑定 TOTP MFA。

2. **上线前必配的 6 项核心密钥（放 `.env` `chmod 600`，严禁入 Git）**：
   - `CP_MASTER_KEK`：32 字节 Base64 主加密密钥（加密存库 Ed25519 私钥、Bifrost VK、IdP Secret、TOTP 种子；**必须与数据库备份物理分开保管**）。
   - `BIFROST_ADMIN_USER` / `BIFROST_ADMIN_PASSWORD`：本机 Bifrost 管理账密（仅由 `cp-server`/`cp-worker` 使用）。
   - `CP_BIFROST_BRIDGE_SECRET`：Caddy `:15000` 与控制面之间的防越权桥接密钥。
   - `INTERNAL_SERVICE_KEY`（兜底）与 `CP_SERVICE_KEYS`（推荐按服务隔离，如 `agent-platform:<k1>,filebase:<k2>,mem0:<k3>,egress:<k4>`）：各下辖服务**各自独立**的内网互信密钥（一服务一钥匙，单点泄露可独立轮换不牵连其他服务）。

### 3.5 云端多机 HA 平滑演进（Kubernetes / 阿里云 ACK）
- 业务代码**一行不改**：通过 `deploy/helm/control-plane/` 部署：
  - `cp-server`（Deployment `replicas: 2+` + HPA，完全无状态）；
  - `cp-worker`（Deployment `replicas: 2`，PostgreSQL `FOR UPDATE SKIP LOCKED` 天然多副本互斥不重复消费）；
  - 数据底座切换为阿里云 **RDS PostgreSQL 16** + **云 Redis**；
  - 用 K8s `NetworkPolicy` 精确替代单机网桥隔离（Bifrost 管理口 `ClusterIP` 仅放行 `app=control-plane` Pod）。

### 3.6 离线交付与日常备份还原清单
- **全离线交付包**：`cp-server`/`cp-worker` 单镜像（~25 MiB）+ `postgres:16-alpine` + `redis:7-alpine` + `docker-compose.yml` + 引导与收编脚本 `cp-ctl`。
- **备份与还原口诀**：
  - 每日定时 `docker compose exec -T cp-postgres pg_dump -Fc -U cp cp_db > cp-$(date +%F).dump`（保留 30 天）+ 本机 Bifrost `./scripts/ctl.sh backup`；
  - 按月归档导出 `audit_events` 旧分区并记录 SHA-256；
  - 灾备还原时：准备同一把 `CP_MASTER_KEK` → `pg_restore` 恢复控制面库 → 重启 `cp-worker` 自动执行一次全量 Bifrost 对账即恢复 100% 业务！

---

## 4. 零停机平滑迁移方案（不炸现有 4 个服务与现网 4 把 VK）

为了避免“一刀切上线导致现有沙箱、DSH、监控探针全挂”，严格按 **4 个渐进阶段**切换，每步均可独立回滚：

| 迁移阶段 | 核心动作 | 兼容性与回滚保障 | 验收里程碑 |
| :--- | :--- | :--- | :--- |
| **Phase A<br>并行建塔（零影响）** | 部署 `control-plane`（PG 15 表 + Redis）；初始化默认租户、项目、7 个系统角色；录入管理员与测试用户；**只读导入/收编** Bifrost 现网 4 把 VK（`personal-external-cli`、`mem0-test`、`macmini-monitor-probe`、`agent-hub-sandboxes`）与 5 个 MCP 清单 | 4 个下游服务流量零切换，老流程 100% 照常跑 | 管理台可登录、可配角色与策略模板；RBAC Simulator 输出精准；Bifrost 同步通道打通 |
| **Phase B<br>双轨验签灰度** | `agent-platform`、`filebase`、`mem0` 集成 `cp-auth-sdk`（开启 `AUTH_COMPAT_LEGACY=true`：优先验 Ed25519 JWKS，旧票临时兜底）；`agent-platform` 新增灰度开关 `CP_DYNAMIC_SANDBOX_BUNDLE=true`，新沙箱开始拿隔离 VK 与三件套门票 | 任一服务异常，关掉灰度开关 10 秒切回旧逻辑 | 新建沙箱拿到独立隔离 VK；在 Bifrost 日志里能区分出具体项目与用户；`filebase` 与 `mem0` 权限校验生效 |
| **Phase C<br>全面收口切主** | ① `agent-platform` 彻底关闭 `AUTH_DEV_TOKEN` 与旧 HS256 兼容；② `viking-bridge` 切纯控制面模式；③ Bifrost Caddy `:15000` 锁死回环，全部管理走控制面代理；④ 现网全局超级 VK `agent-hub-sandboxes` 置 `is_active=false` 退役 | 保留 Bifrost 备份快照与超管本机应急突破口（仅本机 SSH 可达） | 局域网无法直连 `:15000`；普通开发无法调用 `mac_host_monitor` MCP 或改 LLM 供应商 |
| **Phase D<br>红蓝撤权演练** | 跑一次全自动端到端压测与封杀演练：测试账号同时开着云端沙箱 + Collabora 协同编辑 + Mem0 读写 + 本机 CLI 调模型 → 管理员点「冻结账号」 | 验证极端断网场景：手动停掉 Bifrost 1 分钟后恢复，验证 Outbox + 5min Reconciler 自动补齐状态 | **4 个服务均在 < 1 秒内全部拦截并返回 `401`**，活跃沙箱自动暂停，统一审计中心完整记录 Diff 与 4 端回流日志 |

---

## 5. 研发实施路线图（M0 → M4，预计 6~8 周）

| 阶段 | 预计周期 | 核心目标 | 关键交付物 | 验收标准（DoD） |
| :--- | :---: | :--- | :--- | :--- |
| **M0 · 骨架与底座** | 1 周 | 跑通工程骨架、建表与加解密基础 | Rust Workspace + `0001_init.sql`（15 表）+ `cp-crypto`（Ed25519 JWKS / Argon2id / AES-256-GCM）+ Docker Compose | 空库幂等迁移通过；`/.well-known/jwks.json` 正常吐出公钥；单测全绿 |
| **M1 · AuthN + 核心 RBAC + SDK** | 2 周 | 账号、登录、三层 RBAC 裁决与下游 SDK 成型 | 本地登录/MFA/Refresh 轮换/PAT + OIDC/LDAP 接入 + 7 系统角色 & 5 步裁决器 + `cp-auth-sdk`（Rust & TS）+ 权限模拟 API | 显式 Deny 覆盖 Allow、Agent 权限衰减、Refresh 重放吊销整链单测 100% 通过 |
| **M2 · Bifrost 双平面接管** | 1.5~2 周 | 彻底拿下本机 Bifrost 管理面与数据面 | `:15000` RBAC 代理 + Outbox Worker + `Customer/Team/VK` 自动编排 + 现网 4 VK 收编脚本 + 5min 漂移对账 + 零停机 VK 轮换 | 改一次策略模板 1 秒内同步到 Bifrost；手改受管 VK 在 5 分钟内自动自愈；租户日志严格行隔离 |
| **M3 · 三大业务服务全量接入** | 1.5 周 | `agent-platform`、`filebase`、`mem0` 全面切换 | `mint-sandbox-bundle` 接口 + `agent-platform` 路由 RBAC 改造 + `filebase` 能力票与撤权联调 + `mem0` 三域权限与提案审批联调 + 审计汇聚 | 完整跑通「张三的一天」6 幕 E2E 自动化测试；撤权全链路 < 1 秒拦截 |
| **M4 · 管理台打磨与生产交付** | 1~1.5 周 | 交付符合 `design-spec` 的优雅后台与离线包 | React 19 SPA 7 大模块（Light/Dark、权限矩阵、RBAC Simulator、Type-to-Confirm、DiffViewer）+ 离线交付包 + 灾备演练手册 | Light/Dark 双主题 WCAG AA 验收通过；完成「删库 → 备份恢复 → 验证解密与撤权」完整演练 |

---

## 6. 核心风险登记表与应对预案

| 风险项 | 等级 | 触发后果 | 预防与兜底机制 |
| :--- | :---: | :--- | :--- |
| **Bifrost 升级版本导致 Governance API 字段变化** | 高 | VK 自动同步失败，新成员拿不到模型钥匙 | 抽象 `BifrostClient` 适配层 + 每次升级前用测试实例跑契约测试；同步失败进 Outbox 重试并立刻触发告警（不影响既有 VK 使用） |
| **控制面单点短暂故障影响业务** | 高 | 新登录与新签票短暂不可用 | 已签发 Ed25519 短效票在有效期内由下游本地验签**零依赖放行**；沙箱运行中持有的 Bifrost VK 直连 `:8088` 不受影响；架构完全无状态，生产支持多副本 HA |
| **主加密密钥（`CP_MASTER_KEK`）丢失或泄露** | 高 | 无法解密存库私钥/VK，或静态密文暴露 | 支持 KEK 版本号与在线重加密轮换；备份脚本强制分离数据库备份与 KEK 存放位置 |
| **最后一位平台超管被误冻结/忘密码（锁死自己）** | 中 | 管理台无人能登录 | 后端硬约束：**禁止冻结或降级最后一个活跃的 `platform_super_admin`**；同时提供本机 CLI `cp-ctl emergency-reset` 应急重置命令 |
| **外部 IdP（飞书/AD）短时断网** | 中 | 企业员工无法走 SSO 登录 | 本地紧急管理员账号始终保留离线可登录能力（需强密码 + TOTP MFA），确保断网时运维不失联 |

---

## 7. 开工 M0 前仅需确认的 3 个运维参数

整套架构已 100% 定稿，在真正启动 M0 敲代码前，按你的实际运行环境填入下面 3 个具体参数即可：

1. **统一入口域名 / 端口约定**：例如内网统一用 `https://cp.internal` 还是 Mac mini 现网先用端口（如 `:8400`）+ Tailscale 域名？
2. **默认配额与有效期基线**：默认月度预算（如开发 `$50/月`、项目 `$300/月`）、Access JWT 有效期（推荐 `15m`）、PAT 最长有效期（推荐 `90d`）、审计日志留存周期（推荐 `180d` 或 `365d`）。
3. **首批外部 IdP 对接目标**：M1 是否先纯跑通本地账密 + MFA，还是同步接入某个具体的外部 IdP（如飞书 / 钉钉 / Keycloak / GitHub OAuth）？
