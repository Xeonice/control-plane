import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { FileDiff, RefreshCw } from "lucide-react";
import { apiFetch, type AuditRecord } from "../lib/api";
import { DiffViewerDrawer } from "../components/Shell";

export function AuditPage() {
  const [sourceFilter, setSourceFilter] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [selected, setSelected] = useState<AuditRecord | null>(null);

  const qs = new URLSearchParams();
  if (sourceFilter) qs.set("source_service", sourceFilter);
  if (actionFilter) qs.set("action", actionFilter);
  if (outcomeFilter) qs.set("outcome", outcomeFilter);
  qs.set("limit", "100");

  const { data, isFetching, refetch } = useQuery({
    queryKey: ["audit-events", sourceFilter, actionFilter, outcomeFilter],
    queryFn: () => apiFetch<{ items: AuditRecord[] }>(`/api/v1/audit/events?${qs.toString()}`),
  });

  const items = data?.items ?? [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600 }}>统一审计中心（Append-Only + Before/After Diff）</h1>
          <p style={{ margin: "4px 0 0", fontSize: 13, color: "var(--ah-text-muted)" }}>
            按月分区不可篡改存储，汇总控制面与 4 个下游服务操作记录；所有密码/密钥/VK 字段自动脱敏为 [REDACTED]
          </p>
        </div>
        <button type="button" className="ah-btn ah-btn-secondary" onClick={() => refetch()} disabled={isFetching}>
          <RefreshCw size={14} />
          <span>刷新流水</span>
        </button>
      </div>

      {/* Filter Bar */}
      <div className="ah-panel" style={{ padding: 12, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 10 }}>
        <select className="ah-input ah-input-sm" value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)}>
          <option value="">全部来源服务</option>
          <option value="control-plane">control-plane</option>
          <option value="agent-platform">agent-platform</option>
          <option value="filebase">filebase</option>
          <option value="mem0">mem0</option>
          <option value="bifrost">bifrost</option>
        </select>
        <input
          className="ah-input ah-input-sm font-mono-num"
          placeholder="精确筛选 action（如 iam.principal.disabled）"
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
        />
        <select className="ah-input ah-input-sm" value={outcomeFilter} onChange={(e) => setOutcomeFilter(e.target.value)}>
          <option value="">全部结果</option>
          <option value="success">success</option>
          <option value="denied">denied</option>
          <option value="error">error</option>
        </select>
      </div>

      <div className="ah-panel" style={{ overflow: "hidden" }}>
        <div style={{ overflowX: "auto" }}>
          <table className="ah-table">
            <thead>
              <tr>
                <th>发生时间</th>
                <th>来源</th>
                <th>动作 (Action)</th>
                <th>操作者</th>
                <th>资源</th>
                <th>结果</th>
                <th>Diff</th>
              </tr>
            </thead>
            <tbody>
              {items.map((ev) => (
                <tr key={ev.id} style={{ cursor: "pointer" }} onClick={() => setSelected(ev)}>
                  <td className="font-mono-num" style={{ fontSize: 12, color: "var(--ah-text-muted)" }}>
                    {new Date(ev.occurred_at).toLocaleString("zh-CN")}
                  </td>
                  <td className="font-mono-num" style={{ fontSize: 12 }}>{ev.source_service}</td>
                  <td className="font-mono-num" style={{ fontWeight: 500 }}>{ev.action}</td>
                  <td className="font-mono-num" style={{ fontSize: 12 }}>{ev.actor_id.slice(0, 14)}</td>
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
                      {ev.outcome}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="ah-btn ah-btn-secondary ah-btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelected(ev);
                      }}
                    >
                      <FileDiff size={12} />
                      <span>查看</span>
                    </button>
                  </td>
                </tr>
              ))}
              {items.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ textAlign: "center", color: "var(--ah-text-muted)", padding: 28 }}>
                    没有符合条件的审计事件
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <DiffViewerDrawer record={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
