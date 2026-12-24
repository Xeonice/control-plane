import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, SlidersHorizontal } from "lucide-react";
import { apiFetch, type PolicyProfile } from "../lib/api";

export function PoliciesPage() {
  const qc = useQueryClient();
  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [models, setModels] = useState("claude-sonnet-4-5, gpt-4o-mini");
  const [mcpClient, setMcpClient] = useState("context7");
  const [budgetUsd, setBudgetUsd] = useState("80");
  const [allowDownload, setAllowDownload] = useState(true);
  const [watermark, setWatermark] = useState("{{display_name}} | {{date}}");
  const [maxSandboxes, setMaxSandboxes] = useState("3");
  const [err, setErr] = useState<string | null>(null);

  const { data } = useQuery({
    queryKey: ["policy-profiles"],
    queryFn: () => apiFetch<{ items: PolicyProfile[] }>("/api/v1/iam/policy-profiles"),
  });
  const profiles = data?.items ?? [];

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      const modelList = models
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      await apiFetch("/api/v1/iam/policy-profiles", {
        method: "POST",
        body: JSON.stringify({
          tenant_id: null,
          name,
          description: desc,
          spec: {
            bifrost: {
              allowed_providers: [
                {
                  provider: "anthropic",
                  weight: 1.0,
                  allowed_models: modelList,
                  blacklisted_models: [],
                  key_ids: ["*"],
                },
              ],
              mcp_acl: mcpClient.trim()
                ? [{ mcp_client_name: mcpClient.trim(), tools_to_execute: ["*"] }]
                : [],
              budget: { max_limit_usd: Number(budgetUsd) || 50, reset_duration: "1M" },
              rate_limit: {
                request_max_limit: 60,
                request_reset_duration: "1m",
                token_max_limit: 300000,
                token_reset_duration: "1h",
              },
            },
            filebase_dlp: {
              allow_download: allowDownload,
              allow_print: false,
              allow_copy: allowDownload,
              watermark_template: watermark,
            },
            agent_limits: {
              max_concurrent_sandboxes: Number(maxSandboxes) || 2,
              allowed_scheduling_policies: ["busy_fork", "reuse_workspace"],
            },
          },
        }),
      });
      setCreateOpen(false);
      setName("");
      setDesc("");
      qc.invalidateQueries({ queryKey: ["policy-profiles"] });
    } catch (e: any) {
      setErr(e.message);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600 }}>统一策略模板（PolicyProfile）</h1>
          <p style={{ margin: "4px 0 0", fontSize: 13, color: "var(--ah-text-muted)" }}>
            一次定义同时编译下发至 Bifrost Virtual Key（模型/MCP/预算）、Filebase DLP 水印策略与 Agent 沙箱配额
          </p>
        </div>
        <button type="button" className="ah-btn ah-btn-primary" onClick={() => setCreateOpen((v) => !v)}>
          <Plus size={14} />
          <span>新建策略模板</span>
        </button>
      </div>

      {err && (
        <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--ah-status-danger-bg)", color: "var(--ah-status-danger-fg)", fontSize: 13 }}>
          {err}
        </div>
      )}

      {createOpen && (
        <form onSubmit={handleCreate} className="ah-panel" style={{ padding: 16, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))", gap: 12 }}>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>策略名称</label>
            <input className="ah-input font-mono-num" value={name} onChange={(e) => setName(e.target.value)} placeholder="intern-restricted" required />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>说明</label>
            <input className="ah-input" value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="实习生限制策略" />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>Bifrost 允许模型（逗号分隔）</label>
            <input className="ah-input font-mono-num" value={models} onChange={(e) => setModels(e.target.value)} />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>Bifrost MCP 白名单</label>
            <input className="ah-input font-mono-num" value={mcpClient} onChange={(e) => setMcpClient(e.target.value)} />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>月度模型预算 (USD)</label>
            <input className="ah-input font-mono-num" type="number" value={budgetUsd} onChange={(e) => setBudgetUsd(e.target.value)} />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>Filebase 水印模板</label>
            <input className="ah-input font-mono-num" value={watermark} onChange={(e) => setWatermark(e.target.value)} />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>最大并发沙箱数</label>
            <input className="ah-input font-mono-num" type="number" value={maxSandboxes} onChange={(e) => setMaxSandboxes(e.target.value)} />
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, paddingTop: 18 }}>
            <input id="dlp-dl" type="checkbox" checked={allowDownload} onChange={(e) => setAllowDownload(e.target.checked)} />
            <label htmlFor="dlp-dl" style={{ fontSize: 13 }}>允许 Filebase 原文件下载</label>
          </div>
          <div style={{ gridColumn: "1 / -1", display: "flex", gap: 8 }}>
            <button type="submit" className="ah-btn ah-btn-primary">创建策略模板</button>
            <button type="button" className="ah-btn ah-btn-secondary" onClick={() => setCreateOpen(false)}>取消</button>
          </div>
        </form>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))", gap: 14 }}>
        {profiles.map((p) => (
          <div key={p.id} className="ah-panel" style={{ padding: 18, display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <SlidersHorizontal size={15} />
                  <span className="font-mono-num" style={{ fontWeight: 600, fontSize: 14 }}>{p.name}</span>
                </div>
                <div style={{ fontSize: 12, color: "var(--ah-text-muted)", marginTop: 4 }}>{p.description}</div>
              </div>
              <span className="ah-badge ah-badge-neutral font-mono-num">v{p.version}</span>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, fontSize: 12 }}>
              <div style={{ padding: 10, borderRadius: 8, background: "var(--ah-bg-subtle)" }}>
                <div style={{ fontWeight: 600, marginBottom: 4 }}>Bifrost 网关策略</div>
                <div className="font-mono-num">
                  预算: ${p.spec.bifrost.budget?.max_limit_usd ?? 0}/{p.spec.bifrost.budget?.reset_duration ?? "1M"}
                </div>
                <div className="font-mono-num" style={{ color: "var(--ah-text-muted)", marginTop: 2 }}>
                  厂商: {p.spec.bifrost.allowed_providers.map((x) => x.provider).join(", ") || "无"}
                </div>
                <div className="font-mono-num" style={{ color: "var(--ah-text-muted)", marginTop: 2 }}>
                  MCP: {p.spec.bifrost.mcp_acl.map((x) => x.mcp_client_name).join(", ") || "禁止全部"}
                </div>
              </div>
              <div style={{ padding: 10, borderRadius: 8, background: "var(--ah-bg-subtle)" }}>
                <div style={{ fontWeight: 600, marginBottom: 4 }}>Filebase DLP & Agent</div>
                <div>
                  下载原件:{" "}
                  <span className={`ah-badge ${p.spec.filebase_dlp.allow_download ? "ah-badge-success" : "ah-badge-danger"}`}>
                    {p.spec.filebase_dlp.allow_download ? "允许" : "禁止 (严锁)"}
                  </span>
                </div>
                <div className="font-mono-num" style={{ color: "var(--ah-text-muted)", marginTop: 4 }}>
                  并发沙箱上限: {p.spec.agent_limits.max_concurrent_sandboxes}
                </div>
              </div>
            </div>
            <div className="font-mono-num" style={{ fontSize: 11.5, color: "var(--ah-text-muted)" }}>
              水印模板: {p.spec.filebase_dlp.watermark_template}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
