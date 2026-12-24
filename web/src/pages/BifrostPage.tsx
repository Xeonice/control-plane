import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, RefreshCw, ShieldCheck } from "lucide-react";
import { apiFetch, type BifrostBinding } from "../lib/api";

export function BifrostPage() {
  const qc = useQueryClient();
  const [adminTab, setAdminTab] = useState<"bindings" | "providers" | "mcp" | "logs">("bindings");
  const [reconciling, setReconciling] = useState(false);
  const [reconcileMsg, setReconcileMsg] = useState<string | null>(null);

  const { data: bindingsData } = useQuery({
    queryKey: ["bifrost-bindings"],
    queryFn: () => apiFetch<{ items: BifrostBinding[] }>("/api/v1/iam/bifrost/bindings"),
  });

  const { data: adminProxyData, isFetching: proxyLoading, error: proxyErr } = useQuery({
    queryKey: ["bifrost-admin", adminTab],
    enabled: adminTab !== "bindings",
    queryFn: () => {
      const path =
        adminTab === "providers"
          ? "/api/v1/bifrost-admin/api/providers"
          : adminTab === "mcp"
            ? "/api/v1/bifrost-admin/api/mcp/clients"
            : "/api/v1/bifrost-admin/api/logs";
      return apiFetch<any>(path);
    },
  });

  const bindings = bindingsData?.items ?? [];

  const handleReconcile = async () => {
    setReconciling(true);
    setReconcileMsg(null);
    try {
      const s = await apiFetch<{ checked_bindings: number; drifted_found: number; remediated: number }>(
        "/api/v1/iam/bifrost/reconcile",
        { method: "POST" }
      );
      setReconcileMsg(
        `对账完成：检查 ${s.checked_bindings} 条受控映射，发现漂移 ${s.drifted_found} 项，已自动自愈 ${s.remediated} 项`
      );
      qc.invalidateQueries({ queryKey: ["bifrost-bindings"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    } catch (e: any) {
      setReconcileMsg(`对账异常：${e.message}`);
    } finally {
      setReconciling(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600 }}>Bifrost 网关双面治理（Data + Admin Plane）</h1>
          <p style={{ margin: "4px 0 0", fontSize: 13, color: "var(--ah-text-muted)" }}>
            数据面自动编排 Customer / Team / Virtual Key（5 分钟防漂移对账）；管理面经由 Control Plane RBAC 代理安全访问 :15000
          </p>
        </div>
        <button type="button" className="ah-btn ah-btn-primary" onClick={handleReconcile} disabled={reconciling}>
          <RefreshCw size={14} />
          <span>{reconciling ? "正在对账..." : "立即漂移对账 (Reconcile)"}</span>
        </button>
      </div>

      {reconcileMsg && (
        <div className="ah-panel" style={{ padding: "10px 14px", fontSize: 13, display: "flex", alignItems: "center", gap: 8 }}>
          <CheckCircle2 size={15} style={{ color: "var(--ah-status-success-fg)" }} />
          <span>{reconcileMsg}</span>
        </div>
      )}

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
        {[
          { id: "bindings", label: `受控映射清单 (${bindings.length})` },
          { id: "providers", label: "上游模型厂商 (:15000 代理)" },
          { id: "mcp", label: "上游 MCP Server (:15000 代理)" },
          { id: "logs", label: "网关调用日志 (按租户行级过滤)" },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            className={`ah-btn ah-btn-sm ${adminTab === t.id ? "ah-btn-primary" : "ah-btn-secondary"}`}
            onClick={() => setAdminTab(t.id as any)}
          >
            {t.label}
          </button>
        ))}
      </div>

      {adminTab === "bindings" ? (
        <div className="ah-panel" style={{ overflow: "hidden" }}>
          <div style={{ overflowX: "auto" }}>
            <table className="ah-table">
              <thead>
                <tr>
                  <th>对象类型</th>
                  <th>Bifrost 对象 ID</th>
                  <th>VK 前缀</th>
                  <th>状态</th>
                  <th>同步状态</th>
                  <th>策略哈希</th>
                </tr>
              </thead>
              <tbody>
                {bindings.map((b) => (
                  <tr key={b.id}>
                    <td className="font-mono-num" style={{ fontWeight: 500 }}>{b.entity_kind}</td>
                    <td className="font-mono-num">{b.bifrost_object_id}</td>
                    <td className="font-mono-num" style={{ color: "var(--ah-text-muted)" }}>
                      {b.bifrost_vk_prefix ? `${b.bifrost_vk_prefix}••••` : "—"}
                    </td>
                    <td>
                      <span className={`ah-badge ${b.is_active ? "ah-badge-success" : "ah-badge-danger"}`}>
                        {b.is_active ? "active" : "revoked"}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`ah-badge ${
                          b.sync_status === "synced"
                            ? "ah-badge-success"
                            : b.sync_status === "drift" || b.sync_status === "failed"
                              ? "ah-badge-danger"
                              : "ah-badge-warning"
                        }`}
                      >
                        {b.sync_status}
                      </span>
                    </td>
                    <td className="font-mono-num" style={{ fontSize: 11.5, color: "var(--ah-text-muted)" }}>
                      {b.desired_policy_hash.slice(0, 14)}
                    </td>
                  </tr>
                ))}
                {bindings.length === 0 && (
                  <tr>
                    <td colSpan={6} style={{ textAlign: "center", color: "var(--ah-text-muted)", padding: 28 }}>
                      暂无受控 Bifrost 映射；当您为用户分配项目角色或执行 <code>cp-ctl bifrost adopt</code> 后将自动出现在此列表。
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="ah-panel" style={{ padding: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12, fontSize: 13 }}>
            <ShieldCheck size={15} style={{ color: "var(--ah-status-success-fg)" }} />
            <span>
              已通过 Control Plane RBAC 代理安全透传（浏览器不持有 Bifrost Basic Auth 与 <code>X-CP-Bifrost-Bridge</code> 密钥）
            </span>
          </div>
          {proxyLoading ? (
            <div style={{ color: "var(--ah-text-muted)", fontSize: 13 }}>正在请求 Bifrost :15000 代理...</div>
          ) : proxyErr ? (
            <div style={{ color: "var(--ah-status-danger-fg)", fontSize: 13 }}>
              {(proxyErr as Error).message}
            </div>
          ) : (
            <pre
              className="font-mono-num"
              style={{
                margin: 0,
                padding: 14,
                borderRadius: 8,
                background: "var(--ah-bg-subtle)",
                border: "1px solid var(--ah-border-subtle)",
                fontSize: 12,
                overflowX: "auto",
                maxHeight: 420,
              }}
            >
              {JSON.stringify(adminProxyData, null, 2)}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
