import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Play, Plus, ShieldOff } from "lucide-react";
import { apiFetch, type PermissionItem, type Principal, type Project, type Role, type Tenant } from "../lib/api";

export function RbacPage() {
  const qc = useQueryClient();
  const [view, setView] = useState<"matrix" | "simulator">("matrix");
  const [domainFilter, setDomainFilter] = useState<string>("all");

  // Custom role creator
  const [createOpen, setCreateOpen] = useState(false);
  const [rSlug, setRSlug] = useState("");
  const [rName, setRName] = useState("");
  const [rScope, setRScope] = useState<"tenant" | "project">("project");
  const [rPerms, setRPerms] = useState<string[]>(["filebase.artifact:read", "filebase.artifact:preview"]);
  const [err, setErr] = useState<string | null>(null);

  // Simulator state
  const [simPrincipal, setSimPrincipal] = useState("");
  const [simTenant, setSimTenant] = useState("");
  const [simProject, setSimProject] = useState("");
  const [simResult, setSimResult] = useState<any>(null);
  const [simLoading, setSimLoading] = useState(false);

  const { data: rolesData } = useQuery({
    queryKey: ["roles"],
    queryFn: () => apiFetch<{ items: Role[] }>("/api/v1/iam/roles"),
  });
  const { data: permsData } = useQuery({
    queryKey: ["permissions"],
    queryFn: () => apiFetch<{ items: PermissionItem[] }>("/api/v1/iam/permissions"),
  });
  const { data: principalsData } = useQuery({
    queryKey: ["principals"],
    queryFn: () => apiFetch<{ items: Principal[] }>("/api/v1/iam/principals"),
  });
  const { data: tenantsData } = useQuery({
    queryKey: ["tenants"],
    queryFn: () => apiFetch<{ items: Tenant[] }>("/api/v1/iam/tenants"),
  });
  const { data: projectsData } = useQuery({
    queryKey: ["projects"],
    queryFn: () => apiFetch<{ items: Project[] }>("/api/v1/iam/projects"),
  });

  const roles = rolesData?.items ?? [];
  const allPerms = permsData?.items ?? [];
  const visiblePerms = allPerms.filter((p) => domainFilter === "all" || p.domain === domainFilter);

  const runSimulation = async () => {
    const pid = simPrincipal || principalsData?.items[0]?.id;
    if (!pid) return;
    setSimLoading(true);
    setErr(null);
    try {
      const res = await apiFetch("/api/v1/iam/rbac/simulate", {
        method: "POST",
        body: JSON.stringify({
          principal_id: pid,
          tenant_id: simTenant || null,
          project_id: simProject || null,
        }),
      });
      setSimResult(res);
    } catch (e: any) {
      setErr(e.message);
      setSimResult(null);
    } finally {
      setSimLoading(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600 }}>角色权限矩阵与交互式 RBAC 仿真器</h1>
          <p style={{ margin: "4px 0 0", fontSize: 13, color: "var(--ah-text-muted)" }}>
            5 大权限域 · 7 个不可删内置系统角色 · 显式 Deny 一票否决 · 5 步评估 Explain Trace
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            className={`ah-btn ${view === "matrix" ? "ah-btn-primary" : "ah-btn-secondary"}`}
            onClick={() => setView("matrix")}
          >
            角色权限矩阵（Compact）
          </button>
          <button
            type="button"
            className={`ah-btn ${view === "simulator" ? "ah-btn-primary" : "ah-btn-secondary"}`}
            onClick={() => setView("simulator")}
          >
            交互式 RBAC 仿真器
          </button>
        </div>
      </div>

      {err && (
        <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--ah-status-danger-bg)", color: "var(--ah-status-danger-fg)", fontSize: 13 }}>
          {err}
        </div>
      )}

      {view === "matrix" ? (
        <>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {[
                { id: "all", label: "全部域" },
                { id: "cp", label: "控制面 (cp)" },
                { id: "agent", label: "Agent 平台" },
                { id: "filebase", label: "Filebase" },
                { id: "memory", label: "Mem0 记忆" },
                { id: "bifrost", label: "Bifrost 网关" },
              ].map((d) => (
                <button
                  key={d.id}
                  type="button"
                  className={`ah-btn ah-btn-sm ${domainFilter === d.id ? "ah-btn-primary" : "ah-btn-secondary"}`}
                  onClick={() => setDomainFilter(d.id)}
                >
                  {d.label}
                </button>
              ))}
            </div>
            <button type="button" className="ah-btn ah-btn-secondary ah-btn-sm" onClick={() => setCreateOpen((v) => !v)}>
              <Plus size={13} />
              <span>新建自定义角色</span>
            </button>
          </div>

          {createOpen && (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setErr(null);
                try {
                  await apiFetch("/api/v1/iam/roles", {
                    method: "POST",
                    body: JSON.stringify({
                      tenant_id: tenantsData?.items[0]?.id ?? null,
                      slug: rSlug,
                      name: rName,
                      description: "自定义细粒度角色",
                      scope_level: rScope,
                      permissions: rPerms,
                    }),
                  });
                  setCreateOpen(false);
                  setRSlug("");
                  setRName("");
                  qc.invalidateQueries({ queryKey: ["roles"] });
                } catch (e: any) {
                  setErr(e.message);
                }
              }}
              className="ah-panel"
              style={{ padding: 16, display: "flex", flexDirection: "column", gap: 12 }}
            >
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 12 }}>
                <div>
                  <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>角色 Slug</label>
                  <input className="ah-input font-mono-num" value={rSlug} onChange={(e) => setRSlug(e.target.value)} placeholder="deny-download" required />
                </div>
                <div>
                  <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>显示名称</label>
                  <input className="ah-input" value={rName} onChange={(e) => setRName(e.target.value)} placeholder="禁止下载原文件" required />
                </div>
                <div>
                  <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>作用域层级</label>
                  <select className="ah-input" value={rScope} onChange={(e) => setRScope(e.target.value as any)}>
                    <option value="project">Project 项目级</option>
                    <option value="tenant">Tenant 租户级</option>
                  </select>
                </div>
              </div>
              <div>
                <div style={{ fontSize: 12, marginBottom: 6, color: "var(--ah-text-muted)" }}>
                  勾选权限项（租户/项目角色受领域不变式保护，禁止包含平台级高危权限）：
                </div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6, maxHeight: 160, overflowY: "auto" }}>
                  {allPerms.map((p) => {
                    const checked = rPerms.includes(p.code);
                    return (
                      <button
                        key={p.code}
                        type="button"
                        className={`ah-btn ah-btn-sm ${checked ? "ah-btn-primary" : "ah-btn-secondary"} font-mono-num`}
                        onClick={() =>
                          setRPerms((prev) =>
                            checked ? prev.filter((x) => x !== p.code) : [...prev, p.code]
                          )
                        }
                      >
                        {p.code}
                      </button>
                    );
                  })}
                </div>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button type="submit" className="ah-btn ah-btn-primary">保存自定义角色</button>
                <button type="button" className="ah-btn ah-btn-secondary" onClick={() => setCreateOpen(false)}>取消</button>
              </div>
            </form>
          )}

          {/* Compact RBAC Matrix */}
          <div className="ah-panel" style={{ overflow: "hidden" }}>
            <div style={{ overflowX: "auto" }}>
              <table className="ah-table">
                <thead>
                  <tr>
                    <th style={{ minWidth: 230 }}>权限编码 & 说明</th>
                    <th>风险</th>
                    {roles.map((r) => (
                      <th key={r.id} style={{ textAlign: "center", minWidth: 105 }}>
                        <div style={{ color: "var(--ah-text-primary)", fontWeight: 600 }}>{r.name}</div>
                        <div className="font-mono-num" style={{ fontSize: 10.5, color: "var(--ah-text-muted)" }}>
                          {r.scope_level}
                        </div>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {visiblePerms.map((perm) => (
                    <tr key={perm.code}>
                      <td style={{ padding: "6px 12px" }}>
                        <div className="font-mono-num" style={{ fontSize: 12, fontWeight: 500 }}>{perm.code}</div>
                        <div style={{ fontSize: 11.5, color: "var(--ah-text-muted)" }}>{perm.label}</div>
                      </td>
                      <td style={{ padding: "6px 12px" }}>
                        <span
                          className={`ah-badge font-mono-num ${
                            perm.risk === "L2"
                              ? "ah-badge-danger"
                              : perm.risk === "L1"
                                ? "ah-badge-warning"
                                : "ah-badge-neutral"
                          }`}
                        >
                          {perm.risk}
                        </span>
                      </td>
                      {roles.map((r) => {
                        const has = r.permissions.includes(perm.code);
                        return (
                          <td key={r.id} style={{ textAlign: "center", padding: "6px 8px" }}>
                            {has ? (
                              <span
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  justifyContent: "center",
                                  width: 20,
                                  height: 20,
                                  borderRadius: 4,
                                  background: "var(--ah-status-success-bg)",
                                  color: "var(--ah-status-success-fg)",
                                }}
                                aria-label="允许"
                              >
                                <Check size={13} />
                              </span>
                            ) : (
                              <span style={{ color: "var(--ah-border-subtle)" }}>—</span>
                            )}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div
            className="ah-panel"
            style={{ padding: 16, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 12, alignItems: "end" }}
          >
            <div>
              <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>主体 (Principal)</label>
              <select className="ah-input" value={simPrincipal} onChange={(e) => setSimPrincipal(e.target.value)}>
                <option value="">选择主体...</option>
                {(principalsData?.items ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.display_name} (@{p.username})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>租户上下文 (Tenant)</label>
              <select className="ah-input" value={simTenant} onChange={(e) => setSimTenant(e.target.value)}>
                <option value="">Platform 平台级</option>
                {(tenantsData?.items ?? []).map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.slug})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>项目上下文 (Project)</label>
              <select className="ah-input" value={simProject} onChange={(e) => setSimProject(e.target.value)}>
                <option value="">不限定具体项目</option>
                {(projectsData?.items ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.slug})
                  </option>
                ))}
              </select>
            </div>
            <button type="button" className="ah-btn ah-btn-primary" onClick={runSimulation} disabled={simLoading}>
              <Play size={14} />
              <span>{simLoading ? "评估中..." : "运行 5 步评估"}</span>
            </button>
          </div>

          {simResult && (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: 12 }}>
              <div className="ah-panel" style={{ padding: 16 }}>
                <div style={{ fontWeight: 600, marginBottom: 10 }}>
                  生效权限 ({simResult.effective_permissions?.length ?? 0})
                </div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6, maxHeight: 240, overflowY: "auto" }}>
                  {(simResult.effective_permissions ?? []).map((p: string) => (
                    <span key={p} className="ah-badge ah-badge-success font-mono-num">{p}</span>
                  ))}
                </div>
                {(simResult.denied_permissions ?? []).length > 0 && (
                  <div style={{ marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--ah-border-subtle)" }}>
                    <div style={{ fontSize: 12, fontWeight: 600, color: "var(--ah-status-danger-fg)", marginBottom: 6, display: "flex", alignItems: "center", gap: 4 }}>
                      <ShieldOff size={13} />
                      <span>显式 Deny 否决项</span>
                    </div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                      {simResult.denied_permissions.map((p: string) => (
                        <span key={p} className="ah-badge ah-badge-danger font-mono-num">{p}</span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="ah-panel" style={{ padding: 16 }}>
                <div style={{ fontWeight: 600, marginBottom: 10 }}>下游派发凭据实时推导结果</div>
                <div style={{ display: "flex", flexDirection: "column", gap: 10, fontSize: 12.5 }}>
                  <div style={{ padding: 10, borderRadius: 8, background: "var(--ah-bg-subtle)" }}>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>Filebase 7 原子能力 + DLP</div>
                    <div className="font-mono-num">caps: [{(simResult.filebase_caps ?? []).join(", ")}]</div>
                    <div className="font-mono-num" style={{ color: "var(--ah-text-muted)", marginTop: 2 }}>
                      download={String(simResult.filebase_dlp?.allow_download)} · print=
                      {String(simResult.filebase_dlp?.allow_print)} · watermark="{simResult.filebase_dlp?.watermark_template}"
                    </div>
                  </div>
                  <div style={{ padding: 10, borderRadius: 8, background: "var(--ah-bg-subtle)" }}>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>Mem0 三层记忆权限</div>
                    <div className="font-mono-num">
                      personal: [{(simResult.memory_scopes?.personal ?? []).join(", ")}]
                    </div>
                    <div className="font-mono-num">
                      workspace: [{(simResult.memory_scopes?.workspace ?? []).join(", ")}]
                    </div>
                    <div className="font-mono-num">
                      team: [{(simResult.memory_scopes?.team ?? []).join(", ")}]
                    </div>
                  </div>
                  <div style={{ padding: 10, borderRadius: 8, background: "var(--ah-bg-subtle)" }}>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>Explain Trace 命中规则</div>
                    {(simResult.explain_trace ?? []).map((t: any) => (
                      <div key={t.binding_id} className="font-mono-num" style={{ fontSize: 11.5 }}>
                        [{t.effect.toUpperCase()}] {t.role_slug} ({t.scope?.scope_type}) · {t.permissions_count} perms
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
