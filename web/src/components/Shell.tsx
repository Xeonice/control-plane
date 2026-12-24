import React, { useEffect, useState } from "react";
import {
  Activity,
  Building2,
  ChevronDown,
  FileSearch,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Users,
  Waypoints,
  X,
} from "lucide-react";
import type { MeContext, SystemMeta } from "../lib/api";

export type NavTab =
  | "overview"
  | "org"
  | "principals"
  | "rbac"
  | "policies"
  | "bifrost"
  | "audit"
  | "credentials";

export const NAV_ITEMS: Array<{
  id: NavTab;
  label: string;
  shortLabel: string;
  icon: React.ComponentType<{ size?: number }>;
  keywords: string;
}> = [
  { id: "overview", label: "总览大盘", shortLabel: "总览", icon: LayoutDashboard, keywords: "overview dashboard jwks" },
  { id: "org", label: "租户与项目", shortLabel: "组织", icon: Building2, keywords: "tenant project workspace" },
  { id: "principals", label: "用户与身份源", shortLabel: "用户", icon: Users, keywords: "user principal service account sso oidc ldap" },
  { id: "rbac", label: "角色矩阵与仿真", shortLabel: "RBAC", icon: ShieldCheck, keywords: "role matrix permission simulator deny" },
  { id: "policies", label: "策略模板", shortLabel: "策略", icon: SlidersHorizontal, keywords: "policy profile dlp budget mcp" },
  { id: "bifrost", label: "Bifrost 治理", shortLabel: "Bifrost", icon: Waypoints, keywords: "bifrost virtual key reconcile proxy gateway" },
  { id: "audit", label: "统一审计中心", shortLabel: "审计", icon: FileSearch, keywords: "audit diff log history" },
  { id: "credentials", label: "我的凭据与安全", shortLabel: "安全", icon: KeyRound, keywords: "pat mfa totp password vk" },
];

export function KijunMark() {
  return (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <rect x="2" y="2" width="20" height="20" rx="5" fill="currentColor" />
      <path d="M8 7V17M15.5 7.5L9.5 12L15.5 16.5" stroke="var(--ah-button-fg)" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function Shell({
  activeTab,
  onSelectTab,
  me,
  meta,
  onLogout,
  children,
}: {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  me: MeContext;
  meta: SystemMeta | null;
  onLogout: () => void;
  children: React.ReactNode;
}) {
  const [collapsed, setCollapsed] = useState(false);
  const [theme, setTheme] = useState<"light" | "dark">(() =>
    document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light"
  );
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState("");
  const [switcherOpen, setSwitcherOpen] = useState(false);

  const toggleTheme = () => {
    const next = theme === "light" ? "dark" : "light";
    setTheme(next);
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("ah-theme-preference", next);
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
        setCmdQuery("");
      } else if (e.key === "Escape") {
        setCmdOpen(false);
        setSwitcherOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const filteredCmds = NAV_ITEMS.filter(
    (item) =>
      !cmdQuery.trim() ||
      item.label.toLowerCase().includes(cmdQuery.toLowerCase()) ||
      item.keywords.includes(cmdQuery.toLowerCase())
  );

  return (
    <div style={{ minHeight: "100vh", display: "flex", flexDirection: "column", background: "var(--ah-bg-canvas)" }}>
      {/* 56px Topbar */}
      <header
        style={{
          height: "var(--ah-shell-h)",
          background: "var(--ah-bg-rail)",
          borderBottom: "1px solid var(--ah-border-subtle)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "0 16px",
          position: "sticky",
          top: 0,
          zIndex: 30,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <button
            type="button"
            className="ah-btn ah-btn-secondary ah-btn-sm"
            style={{ width: 32, padding: 0 }}
            aria-label={collapsed ? "展开侧栏" : "收起侧栏"}
            onClick={() => setCollapsed((v) => !v)}
          >
            {collapsed ? <PanelLeftOpen size={15} /> : <PanelLeftClose size={15} />}
          </button>

          {/* Wordmark + App Switcher */}
          <div style={{ position: "relative" }}>
            <button
              type="button"
              onClick={() => setSwitcherOpen((v) => !v)}
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                background: "transparent",
                border: "none",
                color: "var(--ah-text-primary)",
                cursor: "pointer",
                padding: "4px 6px",
                borderRadius: 6,
              }}
              aria-label="切换下辖系统"
            >
              <KijunMark />
              <span style={{ fontWeight: 600, fontSize: 14, letterSpacing: "-0.01em" }}>
                Kijun Control Plane
              </span>
              <ChevronDown size={14} style={{ color: "var(--ah-text-muted)" }} />
            </button>
            {switcherOpen && (
              <div
                className="ah-panel"
                style={{
                  position: "absolute",
                  top: "calc(100% + 6px)",
                  left: 0,
                  width: 248,
                  padding: 6,
                  zIndex: 50,
                }}
              >
                <div style={{ padding: "6px 8px", fontSize: 11, color: "var(--ah-text-muted)" }}>
                  统一控制面下辖系统
                </div>
                {[
                  { name: "Control Plane", desc: "身份、RBAC、策略与审计 SSOT", current: true },
                  { name: "agent-platform", desc: "沙箱会话与工作区（JWKS + Bundle）", current: false },
                  { name: "filebase", desc: "文件产物与 DLP 水印防泄密", current: false },
                  { name: "mem0", desc: "三层记忆与团队晋升审批", current: false },
                  { name: "bifrost", desc: "模型网关与 MCP 工具双面纳管", current: false },
                ].map((s) => (
                  <div
                    key={s.name}
                    onClick={() => {
                      setSwitcherOpen(false);
                      if (s.name === "bifrost") onSelectTab("bifrost");
                      else if (s.name === "Control Plane") onSelectTab("overview");
                    }}
                    style={{
                      padding: "8px 10px",
                      borderRadius: 6,
                      cursor: "pointer",
                      background: s.current ? "var(--ah-queue-selected-bg)" : "transparent",
                    }}
                  >
                    <div style={{ fontSize: 13, fontWeight: 500, display: "flex", justifyContent: "space-between" }}>
                      <span>{s.name}</span>
                      {s.current && <span className="ah-badge ah-badge-neutral">当前</span>}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--ah-text-muted)" }}>{s.desc}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <span
            className={`ah-badge ${meta?.env_label === "PROD" ? "ah-badge-danger" : "ah-badge-neutral"} font-mono-num`}
          >
            <Activity size={11} />
            {meta?.env_label ?? "LOCAL"}
          </span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <button
            type="button"
            className="ah-btn ah-btn-secondary ah-btn-sm"
            onClick={() => {
              setCmdOpen(true);
              setCmdQuery("");
            }}
            aria-label="打开命令面板"
          >
            <Search size={13} />
            <span>快速跳转</span>
            <kbd
              className="font-mono-num"
              style={{
                fontSize: 11,
                padding: "1px 5px",
                borderRadius: 4,
                border: "1px solid var(--ah-border-subtle)",
                color: "var(--ah-text-muted)",
              }}
            >
              ⌘K
            </kbd>
          </button>

          <button
            type="button"
            className="ah-btn ah-btn-secondary ah-btn-sm"
            style={{ width: 32, padding: 0 }}
            onClick={toggleTheme}
            aria-label={theme === "light" ? "切换深色模式" : "切换浅色模式"}
            title={theme === "light" ? "切换深色模式" : "切换浅色模式"}
          >
            {theme === "light" ? <Moon size={14} /> : <Sun size={14} />}
          </button>

          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: 8,
              paddingLeft: 8,
              borderLeft: "1px solid var(--ah-border-subtle)",
            }}
          >
            <div style={{ textAlign: "right", lineHeight: 1.25 }}>
              <div style={{ fontSize: 13, fontWeight: 500 }}>{me.principal.display_name}</div>
              <div style={{ fontSize: 11, color: "var(--ah-text-muted)" }} className="font-mono-num">
                @{me.principal.username}
                {me.is_platform_admin ? " · SuperAdmin" : ""}
              </div>
            </div>
            <button
              type="button"
              className="ah-btn ah-btn-secondary ah-btn-sm"
              style={{ width: 32, padding: 0 }}
              onClick={onLogout}
              aria-label="退出登录"
              title="退出登录"
            >
              <LogOut size={14} />
            </button>
          </div>
        </div>
      </header>

      {/* Body: Sidebar + Main Canvas */}
      <div style={{ display: "flex", flex: 1, minHeight: 0 }}>
        <aside
          style={{
            width: collapsed ? "var(--ah-rail-width)" : "var(--ah-sidebar-width)",
            background: "var(--ah-bg-rail)",
            borderRight: "1px solid var(--ah-border-subtle)",
            padding: collapsed ? "12px 8px" : "12px 10px",
            display: "flex",
            flexDirection: "column",
            gap: 4,
            flexShrink: 0,
            transition: "width 140ms ease",
          }}
        >
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className="ah-nav-item"
                data-active={active ? "true" : "false"}
                onClick={() => onSelectTab(item.id)}
                title={collapsed ? item.label : undefined}
                aria-label={item.label}
                style={{ justifyContent: collapsed ? "center" : "flex-start" }}
              >
                <Icon size={16} />
                {!collapsed && <span>{item.label}</span>}
              </button>
            );
          })}

          {!collapsed && (
            <div
              style={{
                marginTop: "auto",
                padding: "10px 10px",
                borderRadius: 8,
                background: "var(--ah-bg-subtle)",
                border: "1px solid var(--ah-border-subtle)",
                fontSize: 11,
                color: "var(--ah-text-muted)",
              }}
            >
              <div style={{ fontWeight: 600, color: "var(--ah-text-primary)", marginBottom: 4 }}>
                零信任签发状态
              </div>
              <div className="font-mono-num">算法: EdDSA (Ed25519)</div>
              <div className="font-mono-num">存储: {meta?.store_mode ?? "postgres"}</div>
            </div>
          )}
        </aside>

        <main style={{ flex: 1, padding: "20px 24px", overflowX: "auto", maxWidth: 1440 }}>
          {children}
        </main>
      </div>

      {/* ⌘K Command Palette */}
      {cmdOpen && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.45)",
            display: "flex",
            alignItems: "flex-start",
            justifyContent: "center",
            paddingTop: "14vh",
            zIndex: 80,
          }}
          onClick={() => setCmdOpen(false)}
        >
          <div
            className="ah-panel"
            style={{ width: "min(520px, 92vw)", overflow: "hidden" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                padding: "10px 14px",
                borderBottom: "1px solid var(--ah-border-subtle)",
              }}
            >
              <Search size={15} style={{ color: "var(--ah-text-muted)" }} />
              <input
                autoFocus
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
                placeholder="输入页面名称或关键词（例如 RBAC / Bifrost / 审计 / MFA）..."
                style={{
                  flex: 1,
                  border: "none",
                  background: "transparent",
                  color: "var(--ah-text-primary)",
                  outline: "none",
                  fontSize: 14,
                }}
              />
              <button
                type="button"
                className="ah-btn ah-btn-secondary ah-btn-sm"
                style={{ width: 28, height: 28, padding: 0 }}
                aria-label="关闭命令面板"
                onClick={() => setCmdOpen(false)}
              >
                <X size={13} />
              </button>
            </div>
            <div style={{ padding: 8, maxHeight: 320, overflowY: "auto" }}>
              {filteredCmds.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className="ah-nav-item"
                    data-active={activeTab === item.id ? "true" : "false"}
                    onClick={() => {
                      onSelectTab(item.id);
                      setCmdOpen(false);
                    }}
                  >
                    <Icon size={15} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
              {filteredCmds.length === 0 && (
                <div style={{ padding: 16, textAlign: "center", color: "var(--ah-text-muted)", fontSize: 13 }}>
                  未找到匹配页面
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * Kijun L2 High-Risk Operation Guard: Type-to-Confirm Dialog
 */
export function TypeToConfirmDialog({
  open,
  title,
  description,
  expectedText,
  confirmLabel,
  busy,
  onCancel,
  onConfirm,
}: {
  open: boolean;
  title: string;
  description: string;
  expectedText: string;
  confirmLabel: string;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const [typed, setTyped] = useState("");
  useEffect(() => {
    if (open) setTyped("");
  }, [open]);

  if (!open) return null;
  const matched = typed.trim() === expectedText;

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(0,0,0,0.5)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        zIndex: 90,
      }}
      onClick={() => !busy && onCancel()}
    >
      <div
        className="ah-panel"
        style={{ width: "min(460px, 92vw)", padding: 20 }}
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-label={title}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
          <h3 style={{ margin: 0, fontSize: 16, fontWeight: 600 }}>{title}</h3>
          <span className="ah-badge ah-badge-danger">L2 高危操作</span>
        </div>
        <p style={{ margin: "0 0 14px", fontSize: 13, color: "var(--ah-text-secondary)" }}>
          {description}
        </p>
        <label style={{ display: "block", fontSize: 12, color: "var(--ah-text-muted)", marginBottom: 6 }}>
          请输入 <code className="font-mono-num" style={{ color: "var(--ah-text-primary)", fontWeight: 600 }}>{expectedText}</code> 以确认执行：
        </label>
        <input
          autoFocus
          className="ah-input font-mono-num"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          placeholder={expectedText}
        />
        <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 16 }}>
          <button type="button" className="ah-btn ah-btn-secondary" disabled={busy} onClick={onCancel}>
            取消
          </button>
          <button
            type="button"
            className="ah-btn ah-btn-danger"
            disabled={!matched || busy}
            onClick={onConfirm}
          >
            {busy ? "执行中..." : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

/**
 * Kijun Audit DiffViewer Drawer (Before / After Redacted JSON Comparison)
 */
export function DiffViewerDrawer({
  record,
  onClose,
}: {
  record: {
    id: string;
    occurred_at: string;
    source_service: string;
    action: string;
    actor_id: string;
    resource_type: string;
    resource_id: string;
    outcome: string;
    request_id: string;
    before_state: unknown;
    after_state: unknown;
    details: Record<string, unknown>;
  } | null;
  onClose: () => void;
}) {
  if (!record) return null;

  const beforeText = record.before_state ? JSON.stringify(record.before_state, null, 2) : "— (无变更前快照)";
  const afterText = record.after_state ? JSON.stringify(record.after_state, null, 2) : "— (无变更后快照)";

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(0,0,0,0.45)",
        display: "flex",
        justifyContent: "flex-end",
        zIndex: 90,
      }}
      onClick={onClose}
    >
      <div
        style={{
          width: "min(680px, 94vw)",
          height: "100%",
          background: "var(--ah-bg-surface)",
          borderLeft: "1px solid var(--ah-border-subtle)",
          display: "flex",
          flexDirection: "column",
        }}
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-label="审计变更 Diff 详情"
      >
        <div
          style={{
            padding: "14px 20px",
            borderBottom: "1px solid var(--ah-border-subtle)",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <div>
            <div style={{ fontSize: 15, fontWeight: 600 }} className="font-mono-num">
              {record.action}
            </div>
            <div style={{ fontSize: 12, color: "var(--ah-text-muted)" }} className="font-mono-num">
              {new Date(record.occurred_at).toLocaleString("zh-CN")} · req={record.request_id}
            </div>
          </div>
          <button
            type="button"
            className="ah-btn ah-btn-secondary ah-btn-sm"
            style={{ width: 30, padding: 0 }}
            onClick={onClose}
            aria-label="关闭抽屉"
          >
            <X size={14} />
          </button>
        </div>

        <div style={{ padding: 20, overflowY: "auto", flex: 1, display: "flex", flexDirection: "column", gap: 16 }}>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
              gap: 10,
              padding: 12,
              borderRadius: 8,
              background: "var(--ah-bg-subtle)",
              fontSize: 12,
            }}
          >
            <div>
              <span style={{ color: "var(--ah-text-muted)" }}>来源服务：</span>
              <span className="font-mono-num">{record.source_service}</span>
            </div>
            <div>
              <span style={{ color: "var(--ah-text-muted)" }}>结果：</span>
              <span className="font-mono-num">{record.outcome}</span>
            </div>
            <div>
              <span style={{ color: "var(--ah-text-muted)" }}>操作者：</span>
              <span className="font-mono-num">{record.actor_id}</span>
            </div>
            <div>
              <span style={{ color: "var(--ah-text-muted)" }}>目标资源：</span>
              <span className="font-mono-num">
                {record.resource_type}/{record.resource_id}
              </span>
            </div>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 12 }}>
            <div>
              <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6, color: "var(--ah-status-danger-fg)" }}>
                Before（脱敏前态）
              </div>
              <pre
                className="font-mono-num"
                style={{
                  margin: 0,
                  padding: 12,
                  borderRadius: 8,
                  background: "var(--ah-bg-subtle)",
                  border: "1px solid var(--ah-border-subtle)",
                  fontSize: 11.5,
                  overflowX: "auto",
                  maxHeight: 300,
                }}
              >
                {beforeText}
              </pre>
            </div>
            <div>
              <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6, color: "var(--ah-status-success-fg)" }}>
                After（脱敏后态）
              </div>
              <pre
                className="font-mono-num"
                style={{
                  margin: 0,
                  padding: 12,
                  borderRadius: 8,
                  background: "var(--ah-bg-subtle)",
                  border: "1px solid var(--ah-border-subtle)",
                  fontSize: 11.5,
                  overflowX: "auto",
                  maxHeight: 300,
                }}
              >
                {afterText}
              </pre>
            </div>
          </div>

          <div>
            <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6, color: "var(--ah-text-muted)" }}>
              扩展上下文（Details）
            </div>
            <pre
              className="font-mono-num"
              style={{
                margin: 0,
                padding: 12,
                borderRadius: 8,
                background: "var(--ah-bg-subtle)",
                border: "1px solid var(--ah-border-subtle)",
                fontSize: 11.5,
                overflowX: "auto",
              }}
            >
              {JSON.stringify(record.details ?? {}, null, 2)}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}
