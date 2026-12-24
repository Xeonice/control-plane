import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, Building2, FolderPlus, PauseCircle, Plus } from "lucide-react";
import { apiFetch, type Project, type Tenant } from "../lib/api";
import { TypeToConfirmDialog } from "../components/Shell";

export function OrgPage() {
  const qc = useQueryClient();
  const [selectedTenantId, setSelectedTenantId] = useState<string>(() => {
    const p = new URLSearchParams(window.location.search);
    return p.get("tenant") ?? "";
  });
  const [newTenantOpen, setNewTenantOpen] = useState(false);
  const [tSlug, setTSlug] = useState("");
  const [tName, setTName] = useState("");
  const [tBudget, setTBudget] = useState("500");

  const [newProjOpen, setNewProjOpen] = useState(false);
  const [pSlug, setPSlug] = useState("");
  const [pName, setPName] = useState("");
  const [pDesc, setPDesc] = useState("");
  const [pTenantId, setPTenantId] = useState("");

  const [suspendTarget, setSuspendTarget] = useState<Tenant | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const { data: tenantsData } = useQuery({
    queryKey: ["tenants"],
    queryFn: () => apiFetch<{ items: Tenant[] }>("/api/v1/iam/tenants"),
  });
  const tenants = tenantsData?.items ?? [];

  const { data: projectsData } = useQuery({
    queryKey: ["projects", selectedTenantId],
    queryFn: () =>
      apiFetch<{ items: Project[] }>(
        selectedTenantId
          ? `/api/v1/iam/projects?tenant_id=${encodeURIComponent(selectedTenantId)}`
          : "/api/v1/iam/projects"
      ),
  });
  const projects = projectsData?.items ?? [];

  const selectTenant = (id: string) => {
    setSelectedTenantId(id);
    const url = new URL(window.location.href);
    if (id) url.searchParams.set("tenant", id);
    else url.searchParams.delete("tenant");
    window.history.replaceState({}, "", url.toString());
  };

  const handleCreateTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      await apiFetch("/api/v1/iam/tenants", {
        method: "POST",
        body: JSON.stringify({
          slug: tSlug,
          name: tName,
          quotas: { max_projects: 50, max_sandboxes: 20, monthly_budget_usd: Number(tBudget) || 500 },
        }),
      });
      setTSlug("");
      setTName("");
      setNewTenantOpen(false);
      qc.invalidateQueries({ queryKey: ["tenants"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      const targetTenant = pTenantId || selectedTenantId || tenants[0]?.id;
      await apiFetch("/api/v1/iam/projects", {
        method: "POST",
        body: JSON.stringify({
          tenant_id: targetTenant,
          slug: pSlug,
          name: pName,
          description: pDesc,
        }),
      });
      setPSlug("");
      setPName("");
      setPDesc("");
      setNewProjOpen(false);
      qc.invalidateQueries({ queryKey: ["projects"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleSuspendTenant = async () => {
    if (!suspendTarget) return;
    setBusy(true);
    try {
      await apiFetch(`/api/v1/iam/tenants/${suspendTarget.id}/suspend`, { method: "POST" });
      setSuspendTarget(null);
      qc.invalidateQueries({ queryKey: ["tenants"] });
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600 }}>租户与统一项目空间（Scope SSOT）</h1>
          <p style={{ margin: "4px 0 0", fontSize: 13, color: "var(--ah-text-muted)" }}>
            在控制面创建的项目 UUID 将自动对齐 agent-platform workspace_id、filebase project_id、mem0 workspace 与 bifrost Team
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button type="button" className="ah-btn ah-btn-secondary" onClick={() => setNewTenantOpen((v) => !v)}>
            <Plus size={14} />
            <span>新建租户</span>
          </button>
          <button
            type="button"
            className="ah-btn ah-btn-primary"
            onClick={() => {
              setPTenantId(selectedTenantId || tenants[0]?.id || "");
              setNewProjOpen((v) => !v);
            }}
          >
            <FolderPlus size={14} />
            <span>新建项目空间</span>
          </button>
        </div>
      </div>

      {err && (
        <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--ah-status-danger-bg)", color: "var(--ah-status-danger-fg)", fontSize: 13 }}>
          {err}
        </div>
      )}

      {newTenantOpen && (
        <form onSubmit={handleCreateTenant} className="ah-panel" style={{ padding: 16, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 12, alignItems: "end" }}>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>租户 Slug</label>
            <input className="ah-input font-mono-num" value={tSlug} onChange={(e) => setTSlug(e.target.value)} placeholder="例如 acme" required />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>租户名称</label>
            <input className="ah-input" value={tName} onChange={(e) => setTName(e.target.value)} placeholder="Acme Corp" required />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>月度模型预算 (USD)</label>
            <input className="ah-input font-mono-num" type="number" value={tBudget} onChange={(e) => setTBudget(e.target.value)} />
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="submit" className="ah-btn ah-btn-primary" disabled={busy}>创建租户</button>
            <button type="button" className="ah-btn ah-btn-secondary" onClick={() => setNewTenantOpen(false)}>取消</button>
          </div>
        </form>
      )}

      {newProjOpen && (
        <form onSubmit={handleCreateProject} className="ah-panel" style={{ padding: 16, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 12, alignItems: "end" }}>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>归属租户</label>
            <select className="ah-input" value={pTenantId} onChange={(e) => setPTenantId(e.target.value)} required>
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>{t.name} ({t.slug})</option>
              ))}
            </select>
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>项目 Slug</label>
            <input className="ah-input font-mono-num" value={pSlug} onChange={(e) => setPSlug(e.target.value)} placeholder="例如 project-alpha" required />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>项目名称</label>
            <input className="ah-input" value={pName} onChange={(e) => setPName(e.target.value)} placeholder="核心研发项目 Alpha" required />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>说明</label>
            <input className="ah-input" value={pDesc} onChange={(e) => setPDesc(e.target.value)} placeholder="同步至 Filebase 与 Bifrost Team" />
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="submit" className="ah-btn ah-btn-primary" disabled={busy}>创建并同步下游</button>
            <button type="button" className="ah-btn ah-btn-secondary" onClick={() => setNewProjOpen(false)}>取消</button>
          </div>
        </form>
      )}

      {/* Tenants Grid */}
      <div className="ah-panel" style={{ overflow: "hidden" }}>
        <div style={{ padding: "12px 16px", borderBottom: "1px solid var(--ah-border-subtle)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
            <Building2 size={15} />
            <span>租户列表 ({tenants.length})</span>
          </div>
          {selectedTenantId && (
            <button type="button" className="ah-btn ah-btn-secondary ah-btn-sm" onClick={() => selectTenant("")}>
              查看全部租户项目
            </button>
          )}
        </div>
        <div style={{ overflowX: "auto" }}>
          <table className="ah-table">
            <thead>
              <tr>
                <th>Slug</th>
                <th>名称</th>
                <th>状态</th>
                <th>月预算上限</th>
                <th>最大沙箱</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {tenants.map((t) => (
                <tr
                  key={t.id}
                  style={{
                    cursor: "pointer",
                    background: selectedTenantId === t.id ? "var(--ah-queue-selected-bg)" : undefined,
                  }}
                  onClick={() => selectTenant(t.id)}
                >
                  <td className="font-mono-num" style={{ fontWeight: 500 }}>{t.slug}</td>
                  <td>{t.name}</td>
                  <td>
                    <span className={`ah-badge ${t.status === "active" ? "ah-badge-success" : "ah-badge-danger"}`}>
                      {t.status}
                    </span>
                  </td>
                  <td className="font-mono-num">${t.quotas.monthly_budget_usd}</td>
                  <td className="font-mono-num">{t.quotas.max_sandboxes}</td>
                  <td onClick={(e) => e.stopPropagation()}>
                    {t.status === "active" && t.slug !== "default" && (
                      <button
                        type="button"
                        className="ah-btn ah-btn-secondary ah-btn-sm"
                        onClick={() => setSuspendTarget(t)}
                      >
                        <PauseCircle size={12} />
                        <span>冻结租户</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Projects Table */}
      <div className="ah-panel" style={{ overflow: "hidden" }}>
        <div style={{ padding: "12px 16px", borderBottom: "1px solid var(--ah-border-subtle)", fontWeight: 600 }}>
          统一项目空间 ({projects.length})
        </div>
        <div style={{ overflowX: "auto" }}>
          <table className="ah-table">
            <thead>
              <tr>
                <th>项目名称</th>
                <th>统一 UUID (4 系统共享)</th>
                <th>启用服务</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {projects.map((p) => (
                <tr key={p.id}>
                  <td>
                    <div style={{ fontWeight: 500 }}>{p.name}</div>
                    <div className="font-mono-num" style={{ fontSize: 11.5, color: "var(--ah-text-muted)" }}>{p.slug}</div>
                  </td>
                  <td className="font-mono-num" style={{ fontSize: 12 }}>{p.id}</td>
                  <td>
                    <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                      {p.enabled_services.map((s) => (
                        <span key={s} className="ah-badge ah-badge-neutral font-mono-num">{s}</span>
                      ))}
                    </div>
                  </td>
                  <td>
                    <span className={`ah-badge ${p.status === "active" ? "ah-badge-success" : "ah-badge-neutral"}`}>
                      {p.status}
                    </span>
                  </td>
                  <td>
                    {p.status === "active" && (
                      <button
                        type="button"
                        className="ah-btn ah-btn-secondary ah-btn-sm"
                        onClick={async () => {
                          await apiFetch(`/api/v1/iam/projects/${p.id}/archive`, { method: "POST" });
                          qc.invalidateQueries({ queryKey: ["projects"] });
                        }}
                      >
                        <Archive size={12} />
                        <span>归档</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <TypeToConfirmDialog
        open={Boolean(suspendTarget)}
        title="冻结整个租户"
        description={`冻结租户 "${suspendTarget?.name}" 将立刻阻断其下所有成员的令牌签发，并通过 Outbox 禁用该租户名下所有 Bifrost Virtual Key。`}
        expectedText={suspendTarget?.slug ?? ""}
        confirmLabel="确认冻结租户"
        busy={busy}
        onCancel={() => setSuspendTarget(null)}
        onConfirm={handleSuspendTenant}
      />
    </div>
  );
}
