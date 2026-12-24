import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, KeyRound, RefreshCw, ShieldAlert } from "lucide-react";
import { apiFetch, type AuditRecord, type OverviewStats } from "../lib/api";
import { DiffViewerDrawer, type NavTab } from "../components/Shell";

export function OverviewPage({ onNavigate }: { onNavigate: (tab: NavTab) => void }) {
  const qc = useQueryClient();
  const [selectedAudit, setSelectedAudit] = useState<AuditRecord | null>(null);
  const [rotating, setRotating] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const { data: stats, isLoading } = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewStats>("/api/v1/iam/overview"),
  });

  const { data: jwks } = useQuery({
    queryKey: ["jwks"],
    queryFn: () => apiFetch<{ keys: Array<{ kid: string; alg: string; crv: string }> }>("/.well-known/jwks.json", { skipAuth: true }),
  });

  const { data: ready } = useQuery({
    queryKey: ["readyz"],
    queryFn: () =>
      apiFetch<{ status: string; signing_key_ready: boolean; bifrost_reachable: boolean; store_mode: string }>(
        "/readyz",
        { skipAuth: true }
      ),
  });

  const handleRotateKey = async () => {
    setRotating(true);
    setMsg(null);
    try {
      const res = await apiFetch<{ kid: string }>("/api/v1/iam/signing-keys/rotate", { method: "POST" });
      setMsg(`已平滑轮换 Ed25519 签名密钥至 ${res.kid}（旧公钥将保留 24 小时用于验签）`);
      qc.invalidateQueries({ queryKey: ["jwks"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    } catch (e: any) {
      setMsg(`轮换失败：${e.message}`);
    } finally {
      setRotating(false);
    }
  };

  if (isLoading || !stats) {
    return <div style={{ color: "var(--ah-text-muted)", fontSize: 13 }}>正在加载控制面总览...</div>;
  }

  const kpis = [
    { label: "纳管租户 / 项目空间", value: `${stats.tenants_count} / ${stats.projects_count}`, sub: "三层统一 Scope SSOT", tab: "org" as NavTab },
    {
      label: "活跃用户与服务账号",
      value: `${stats.principals_active} / ${stats.principals_total}`,
      sub: stats.principals_disabled > 0 ? `${stats.principals_disabled} 个已冻结` : "全部正常",
      tab: "principals" as NavTab,
    },
    {
      label: "Bifrost 受控映射",
      value: `${stats.bifrost_bindings_synced} / ${stats.bifrost_bindings_total}`,
      sub: stats.bifrost_bindings_drift > 0 ? `${stats.bifrost_bindings_drift} 项漂移待自愈` : "无漂移",
      tab: "bifrost" as NavTab,
    },
    {
      label: "Outbox 同步队列",
      value: `${stats.outbox_pending}`,
      sub: stats.outbox_dead_letter > 0 ? `${stats.outbox_dead_letter} 条死信` : "分发健康 (<1s)",
      tab: "audit" as NavTab,
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600, letterSpacing: "-0.02em" }}>统一控制面总览</h1>
          <p style={{ margin: "4px 0 0", fontSize: 13, color: "var(--ah-text-muted)" }}>
            100% 接管 agent-platform、filebase、mem0 与本机 bifrost 的身份、RBAC 权限与审计基线
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button type="button" className="ah-btn ah-btn-secondary" onClick={handleRotateKey} disabled={rotating}>
            <KeyRound size={14} />
            <span>{rotating ? "轮换中..." : "轮换 JWKS 密钥"}</span>
          </button>
          <button type="button" className="ah-btn ah-btn-primary" onClick={() => onNavigate("rbac")}>
            打开 RBAC 仿真器
          </button>
        </div>
      </div>

      {msg && (
        <div
          className="ah-panel"
          style={{ padding: "10px 14px", fontSize: 13, display: "flex", alignItems: "center", gap: 8 }}
        >
          <CheckCircle2 size={15} style={{ color: "var(--ah-status-success-fg)" }} />
          <span>{msg}</span>
        </div>
      )}

      {/* 4 KPI Strip */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12 }}>
        {kpis.map((k) => (
          <div
            key={k.label}
            className="ah-panel"
            style={{ padding: 16, cursor: "pointer" }}
            onClick={() => onNavigate(k.tab)}
          >
            <div style={{ fontSize: 12, color: "var(--ah-text-muted)" }}>{k.label}</div>
            <div className="font-mono-num" style={{ fontSize: 26, fontWeight: 600, margin: "6px 0 4px" }}>
              {k.value}
            </div>
            <div style={{ fontSize: 12, color: "var(--ah-text-muted)" }}>{k.sub}</div>
          </div>
        ))}
      </div>

      {/* Downstream Health & JWKS */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 12 }}>
        <div className="ah-panel" style={{ padding: 16 }}>
          <div style={{ fontSize: 14, fontWeight: 600, marginBottom: 12 }}>下辖 4 大系统对接状态</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {[
              { name: "agent-platform", mode: "JWKS EdDSA + Mint Sandbox Bundle", ok: true },
              { name: "filebase", mode: "Capability JWT (7-Caps + DLP 水印)", ok: true },
              { name: "mem0 (viking-bridge)", mode: "Memory Scope JWT (personal/workspace/team)", ok: true },
              {
                name: "bifrost (Mac mini)",
                mode: "双面纳管 (:8088 VK 自动同步 + :15000 RBAC 代理)",
                ok: ready?.bifrost_reachable ?? true,
              },
            ].map((s) => (
              <div
                key={s.name}
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  padding: "8px 10px",
                  borderRadius: 8,
                  background: "var(--ah-bg-subtle)",
                }}
              >
                <div>
                  <div className="font-mono-num" style={{ fontSize: 13, fontWeight: 500 }}>
                    {s.name}
                  </div>
                  <div style={{ fontSize: 12, color: "var(--ah-text-muted)" }}>{s.mode}</div>
                </div>
                <span className={`ah-badge ${s.ok ? "ah-badge-success" : "ah-badge-warning"}`}>
                  {s.ok ? "已纳管" : "待连接"}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="ah-panel" style={{ padding: 16 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
            <div style={{ fontSize: 14, fontWeight: 600 }}>Ed25519 公钥环（/.well-known/jwks.json）</div>
            <span className="ah-badge ah-badge-info font-mono-num">{jwks?.keys.length ?? 0} keys</span>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {(jwks?.keys ?? []).map((k, idx) => (
              <div
                key={k.kid}
                style={{
                  padding: "8px 10px",
                  borderRadius: 8,
                  background: "var(--ah-bg-subtle)",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                }}
              >
                <div>
                  <div className="font-mono-num" style={{ fontSize: 12.5, fontWeight: 500 }}>
                    {k.kid}
                  </div>
                  <div className="font-mono-num" style={{ fontSize: 11, color: "var(--ah-text-muted)" }}>
                    alg={k.alg} · crv={k.crv}
                  </div>
                </div>
                <span className={`ah-badge ${idx === 0 ? "ah-badge-success" : "ah-badge-neutral"}`}>
                  {idx === 0 ? "Active" : "VerifyOnly"}
                </span>
              </div>
            ))}
          </div>
          <div style={{ marginTop: 12, fontSize: 12, color: "var(--ah-text-muted)" }}>
            内置角色 <span className="font-mono-num">{stats.roles_count}</span> 个 · 策略模板{" "}
            <span className="font-mono-num">{stats.policy_profiles_count}</span> 套
          </div>
        </div>
      </div>

      {/* Recent Audit Events */}
      <div className="ah-panel" style={{ overflow: "hidden" }}>
        <div
          style={{
            padding: "12px 16px",
            borderBottom: "1px solid var(--ah-border-subtle)",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <div style={{ fontSize: 14, fontWeight: 600 }}>近期核心审计流水（点击行查看脱敏 Before/After Diff）</div>
          <button
            type="button"
            className="ah-btn ah-btn-secondary ah-btn-sm"
            onClick={() => qc.invalidateQueries({ queryKey: ["overview"] })}
          >
            <RefreshCw size={12} />
            <span>刷新</span>
          </button>
        </div>
        <div style={{ overflowX: "auto" }}>
          <table className="ah-table">
            <thead>
              <tr>
                <th>时间</th>
                <th>动作</th>
                <th>来源</th>
                <th>目标资源</th>
                <th>结果</th>
              </tr>
            </thead>
            <tbody>
              {stats.recent_audit_events.map((ev) => (
                <tr key={ev.id} style={{ cursor: "pointer" }} onClick={() => setSelectedAudit(ev)}>
                  <td className="font-mono-num" style={{ fontSize: 12, color: "var(--ah-text-muted)" }}>
                    {new Date(ev.occurred_at).toLocaleString("zh-CN")}
                  </td>
                  <td className="font-mono-num" style={{ fontWeight: 500 }}>
                    {ev.action}
                  </td>
                  <td className="font-mono-num" style={{ fontSize: 12 }}>
                    {ev.source_service}
                  </td>
                  <td className="font-mono-num" style={{ fontSize: 12, color: "var(--ah-text-muted)" }}>
                    {ev.resource_type}/{ev.resource_id.slice(0, 12)}
                  </td>
                  <td>
                    <span
                      className={`ah-badge ${
                        ev.outcome === "success"
                          ? "ah-badge-success"
                          : ev.outcome === "denied"
                            ? "ah-badge-warning"
                            : "ah-badge-danger"
                      }`}
                    >
                      {ev.outcome === "denied" && <ShieldAlert size={11} />}
                      {ev.outcome}
                    </span>
                  </td>
                </tr>
              ))}
              {stats.recent_audit_events.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ textAlign: "center", color: "var(--ah-text-muted)", padding: 24 }}>
                    暂无审计事件
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <DiffViewerDrawer record={selectedAudit} onClose={() => setSelectedAudit(null)} />
    </div>
  );
}
