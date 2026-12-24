import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, CheckCircle2, Link2, Plus, UserCheck, UserPlus } from "lucide-react";
import { apiFetch, type Principal, type Project, type Role, type RoleBinding, type Tenant } from "../lib/api";
import { TypeToConfirmDialog } from "../components/Shell";

export function PrincipalsPage() {
  const qc = useQueryClient();
  const [subTab, setSubTab] = useState<"principals" | "idps">("principals");
  const [search, setSearch] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [kind, setKind] = useState<"human" | "service_account">("human");
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [primaryTenant, setPrimaryTenant] = useState("");

  const [bindTarget, setBindTarget] = useState<Principal | null>(null);
  const [bindRoleId, setBindRoleId] = useState("");
  const [bindScopeType, setBindScopeType] = useState<"platform" | "tenant" | "project">("project");
  const [bindTenantId, setBindTenantId] = useState("");
  const [bindProjectId, setBindProjectId] = useState("");
  const [bindEffect, setBindEffect] = useState<"allow" | "deny">("allow");

  const [freezeTarget, setFreezeTarget] = useState<Principal | null>(null);
  const [idpOpen, setIdpOpen] = useState(false);
  const [idpSlug, setIdpSlug] = useState("");
  const [idpName, setIdpName] = useState("");
  const [idpIssuer, setIdpIssuer] = useState("");
  const [idpClientId, setIdpClientId] = useState("");

  const [err, setErr] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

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
  const { data: rolesData } = useQuery({
    queryKey: ["roles"],
    queryFn: () => apiFetch<{ items: Role[] }>("/api/v1/iam/roles"),
  });
  const { data: bindingsData } = useQuery({
    queryKey: ["role-bindings"],
    queryFn: () => apiFetch<{ items: RoleBinding[] }>("/api/v1/iam/role-bindings"),
  });
  const { data: idpsData } = useQuery({
    queryKey: ["idps"],
    queryFn: () => apiFetch<{ items: any[] }>("/api/v1/iam/idps"),
  });

  const principals = (principalsData?.items ?? []).filter(
    (p) =>
      !search.trim() ||
      p.username.includes(search.toLowerCase()) ||
      p.display_name.toLowerCase().includes(search.toLowerCase())
  );
  const tenants = tenantsData?.items ?? [];
  const projects = projectsData?.items ?? [];
  const roles = rolesData?.items ?? [];
  const bindings = bindingsData?.items ?? [];

  const handleCreatePrincipal = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      await apiFetch("/api/v1/iam/principals", {
        method: "POST",
        body: JSON.stringify({
          kind,
          username,
          display_name: displayName,
          email: email || null,
          primary_tenant_id: primaryTenant || tenants[0]?.id || null,
          initial_password: kind === "human" && password ? password : null,
          must_change_password: false,
        }),
      });
      setUsername("");
      setDisplayName("");
      setEmail("");
      setPassword("");
      setCreateOpen(false);
      setNotice("已创建账号并写入统一审计日志");
      qc.invalidateQueries({ queryKey: ["principals"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateBinding = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!bindTarget) return;
    setErr(null);
    setBusy(true);
    try {
      const scope =
        bindScopeType === "platform"
          ? { scope_type: "platform" }
          : bindScopeType === "tenant"
            ? { scope_type: "tenant", tenant_id: bindTenantId || tenants[0]?.id }
            : {
                scope_type: "project",
                tenant_id: bindTenantId || tenants[0]?.id,
                project_id: bindProjectId || projects[0]?.id,
              };
      await apiFetch("/api/v1/iam/role-bindings", {
        method: "POST",
        body: JSON.stringify({
          principal_id: bindTarget.id,
          role_id: bindRoleId,
          scope,
          effect: bindEffect,
        }),
      });
      setBindTarget(null);
      setNotice("角色绑定已生效，已通过 Outbox 同步 Bifrost Virtual Key 与下游鉴权纪元");
      qc.invalidateQueries({ queryKey: ["role-bindings"] });
      qc.invalidateQueries({ queryKey: ["principals"] });
      qc.invalidateQueries({ queryKey: ["bifrost-bindings"] });
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleFreeze = async () => {
    if (!freezeTarget) return;
    setBusy(true);
    setErr(null);
    try {
      await apiFetch(`/api/v1/iam/principals/${freezeTarget.id}/disable`, {
        method: "POST",
        body: JSON.stringify({ reason: "console_admin_freeze" }),
      });
      setNotice(`已冻结 @${freezeTarget.username}，已触发 4 路并发吊销（agent-platform / filebase / mem0 / bifrost VK）`);
      setFreezeTarget(null);
      qc.invalidateQueries({ queryKey: ["principals"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    } catch (e: any) {
      setErr(e.message);
      setFreezeTarget(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600 }}>用户账号、服务主体与企业 SSO 身份源</h1>
          <p style={{ margin: "4px 0 0", fontSize: 13, color: "var(--ah-text-muted)" }}>
            冻结账号将即刻递增 authz_epoch 并通过 Outbox 1 秒内通知 4 个下游系统吊销会话、暂停沙箱与关闭 Bifrost Virtual Key
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            className={`ah-btn ${subTab === "principals" ? "ah-btn-primary" : "ah-btn-secondary"}`}
            onClick={() => setSubTab("principals")}
          >
            用户与服务账号
          </button>
          <button
            type="button"
            className={`ah-btn ${subTab === "idps" ? "ah-btn-primary" : "ah-btn-secondary"}`}
            onClick={() => setSubTab("idps")}
          >
            企业 SSO / OIDC / LDAP
          </button>
        </div>
      </div>

      {err && (
        <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--ah-status-danger-bg)", color: "var(--ah-status-danger-fg)", fontSize: 13 }}>
          {err}
        </div>
      )}
      {notice && (
        <div className="ah-panel" style={{ padding: "10px 14px", fontSize: 13, display: "flex", alignItems: "center", gap: 8 }}>
          <CheckCircle2 size={15} style={{ color: "var(--ah-status-success-fg)" }} />
          <span>{notice}</span>
        </div>
      )}

      {subTab === "principals" ? (
        <>
          <div style={{ display: "flex", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
            <input
              className="ah-input"
              style={{ maxWidth: 320 }}
              placeholder="按用户名或显示名搜索..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <button type="button" className="ah-btn ah-btn-primary" onClick={() => setCreateOpen((v) => !v)}>
              <UserPlus size={14} />
              <span>新建用户 / 服务账号</span>
            </button>
          </div>

          {createOpen && (
            <form onSubmit={handleCreatePrincipal} className="ah-panel" style={{ padding: 16, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))", gap: 12, alignItems: "end" }}>
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>主体类型</label>
                <select className="ah-input" value={kind} onChange={(e) => setKind(e.target.value as any)}>
                  <option value="human">人类用户 (human)</option>
                  <option value="service_account">服务账号 (service_account)</option>
                </select>
              </div>
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>用户名</label>
                <input className="ah-input font-mono-num" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="zhangsan" required />
              </div>
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>显示名</label>
                <input className="ah-input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="张三" required />
              </div>
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>邮箱</label>
                <input className="ah-input" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="zhangsan@acme.com" />
              </div>
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>主租户</label>
                <select className="ah-input" value={primaryTenant} onChange={(e) => setPrimaryTenant(e.target.value)}>
                  <option value="">默认主租户</option>
                  {tenants.map((t) => (
                    <option key={t.id} value={t.id}>{t.name}</option>
                  ))}
                </select>
              </div>
              {kind === "human" && (
                <div>
                  <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>初始密码 (≥8位)</label>
                  <input className="ah-input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="StrongPass123!" />
                </div>
              )}
              <div style={{ display: "flex", gap: 8 }}>
                <button type="submit" className="ah-btn ah-btn-primary" disabled={busy}>创建</button>
                <button type="button" className="ah-btn ah-btn-secondary" onClick={() => setCreateOpen(false)}>取消</button>
              </div>
            </form>
          )}

          {bindTarget && (
            <form onSubmit={handleCreateBinding} className="ah-panel" style={{ padding: 16, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 12, alignItems: "end" }}>
              <div style={{ gridColumn: "1 / -1", fontWeight: 600, fontSize: 13 }}>
                为 @{bindTarget.username} ({bindTarget.display_name}) 分配角色绑定 / 显式 Deny
              </div>
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>角色</label>
                <select
                  className="ah-input"
                  value={bindRoleId}
                  onChange={(e) => {
                    const id = e.target.value;
                    setBindRoleId(id);
                    const r = roles.find((x) => x.id === id);
                    if (r) setBindScopeType(r.scope_level);
                  }}
                  required
                >
                  <option value="">请选择角色...</option>
                  {roles.map((r) => (
                    <option key={r.id} value={r.id}>
                      [{r.scope_level}] {r.name} ({r.slug})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>效果 (Effect)</label>
                <select className="ah-input" value={bindEffect} onChange={(e) => setBindEffect(e.target.value as any)}>
                  <option value="allow">Allow（授予权限）</option>
                  <option value="deny">Deny（显式一票否决）</option>
                </select>
              </div>
              {bindScopeType !== "platform" && (
                <div>
                  <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>租户</label>
                  <select className="ah-input" value={bindTenantId} onChange={(e) => setBindTenantId(e.target.value)}>
                    {tenants.map((t) => (
                      <option key={t.id} value={t.id}>{t.name}</option>
                    ))}
                  </select>
                </div>
              )}
              {bindScopeType === "project" && (
                <div>
                  <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>项目</label>
                  <select className="ah-input" value={bindProjectId} onChange={(e) => setBindProjectId(e.target.value)}>
                    {projects.map((p) => (
                      <option key={p.id} value={p.id}>{p.name}</option>
                    ))}
                  </select>
                </div>
              )}
              <div style={{ display: "flex", gap: 8 }}>
                <button type="submit" className="ah-btn ah-btn-primary" disabled={busy}>保存绑定</button>
                <button type="button" className="ah-btn ah-btn-secondary" onClick={() => setBindTarget(null)}>取消</button>
              </div>
            </form>
          )}

          <div className="ah-panel" style={{ overflow: "hidden" }}>
            <div style={{ overflowX: "auto" }}>
              <table className="ah-table">
                <thead>
                  <tr>
                    <th>主体</th>
                    <th>类型</th>
                    <th>状态</th>
                    <th>鉴权纪元</th>
                    <th>生效角色绑定</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {principals.map((p) => {
                    const pBindings = bindings.filter((b) => b.principal_id === p.id);
                    return (
                      <tr key={p.id}>
                        <td>
                          <div style={{ fontWeight: 500 }}>{p.display_name}</div>
                          <div className="font-mono-num" style={{ fontSize: 11.5, color: "var(--ah-text-muted)" }}>
                            @{p.username} {p.email ? `· ${p.email}` : ""}
                          </div>
                        </td>
                        <td>
                          <span className="ah-badge ah-badge-neutral font-mono-num">{p.kind}</span>
                        </td>
                        <td>
                          <span className={`ah-badge ${p.status === "active" ? "ah-badge-success" : "ah-badge-danger"}`}>
                            {p.status}
                          </span>
                        </td>
                        <td className="font-mono-num">v{p.authz_epoch}</td>
                        <td>
                          <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                            {pBindings.map((b) => {
                              const r = roles.find((x) => x.id === b.role_id);
                              return (
                                <span
                                  key={b.id}
                                  className={`ah-badge ${b.effect === "deny" ? "ah-badge-danger" : "ah-badge-info"} font-mono-num`}
                                >
                                  {b.effect === "deny" ? "DENY:" : ""}
                                  {r?.slug ?? b.role_id.slice(0, 6)}
                                </span>
                              );
                            })}
                            {pBindings.length === 0 && (
                              <span style={{ fontSize: 12, color: "var(--ah-text-muted)" }}>未绑定</span>
                            )}
                          </div>
                        </td>
                        <td>
                          <div style={{ display: "flex", gap: 6 }}>
                            <button
                              type="button"
                              className="ah-btn ah-btn-secondary ah-btn-sm"
                              onClick={() => {
                                setBindTarget(p);
                                setBindTenantId(tenants[0]?.id ?? "");
                                setBindProjectId(projects[0]?.id ?? "");
                              }}
                            >
                              <Link2 size={12} />
                              <span>授权</span>
                            </button>
                            {p.status === "active" ? (
                              <button
                                type="button"
                                className="ah-btn ah-btn-secondary ah-btn-sm"
                                style={{ color: "var(--ah-status-danger-fg)" }}
                                onClick={() => setFreezeTarget(p)}
                              >
                                <Ban size={12} />
                                <span>冻结</span>
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="ah-btn ah-btn-secondary ah-btn-sm"
                                onClick={async () => {
                                  await apiFetch(`/api/v1/iam/principals/${p.id}/enable`, { method: "POST" });
                                  qc.invalidateQueries({ queryKey: ["principals"] });
                                }}
                              >
                                <UserCheck size={12} />
                                <span>解冻</span>
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ display: "flex", justifyContent: "flex-end" }}>
            <button type="button" className="ah-btn ah-btn-primary" onClick={() => setIdpOpen((v) => !v)}>
              <Plus size={14} />
              <span>新增 OIDC / LDAP 身份源</span>
            </button>
          </div>
          {idpOpen && (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                await apiFetch("/api/v1/iam/idps", {
                  method: "POST",
                  body: JSON.stringify({
                    slug: idpSlug,
                    display_name: idpName,
                    protocol: "oidc",
                    enabled: true,
                    config_json: { issuer_url: idpIssuer, client_id: idpClientId, scopes: "openid profile email groups" },
                    jit_provisioning: true,
                    default_tenant_id: tenants[0]?.id ?? null,
                    group_role_mappings: [],
                  }),
                });
                setIdpOpen(false);
                qc.invalidateQueries({ queryKey: ["idps"] });
              }}
              className="ah-panel"
              style={{ padding: 16, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 12, alignItems: "end" }}
            >
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>IdP Slug</label>
                <input className="ah-input font-mono-num" value={idpSlug} onChange={(e) => setIdpSlug(e.target.value)} placeholder="corp-okta" required />
              </div>
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>显示名称</label>
                <input className="ah-input" value={idpName} onChange={(e) => setIdpName(e.target.value)} placeholder="企业 Okta SSO" required />
              </div>
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>OIDC Issuer URL</label>
                <input className="ah-input font-mono-num" value={idpIssuer} onChange={(e) => setIdpIssuer(e.target.value)} placeholder="https://idp.company.com" required />
              </div>
              <div>
                <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>Client ID</label>
                <input className="ah-input font-mono-num" value={idpClientId} onChange={(e) => setIdpClientId(e.target.value)} placeholder="cp-client" required />
              </div>
              <button type="submit" className="ah-btn ah-btn-primary">保存身份源</button>
            </form>
          )}
          <div className="ah-panel" style={{ overflow: "hidden" }}>
            <table className="ah-table">
              <thead>
                <tr>
                  <th>Slug</th>
                  <th>名称</th>
                  <th>协议</th>
                  <th>JIT 自动建号</th>
                  <th>状态</th>
                </tr>
              </thead>
              <tbody>
                {(idpsData?.items ?? []).map((i: any) => (
                  <tr key={i.id}>
                    <td className="font-mono-num">{i.slug}</td>
                    <td>{i.display_name}</td>
                    <td className="font-mono-num">{String(i.protocol).toUpperCase()}</td>
                    <td>{i.jit_provisioning ? "已启用" : "关闭"}</td>
                    <td>
                      <span className={`ah-badge ${i.enabled ? "ah-badge-success" : "ah-badge-neutral"}`}>
                        {i.enabled ? "启用" : "停用"}
                      </span>
                    </td>
                  </tr>
                ))}
                {(idpsData?.items ?? []).length === 0 && (
                  <tr>
                    <td colSpan={5} style={{ textAlign: "center", color: "var(--ah-text-muted)", padding: 24 }}>
                      尚未配置外部企业 SSO 身份源（当前使用内置本地密码 + TOTP MFA 认证）
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <TypeToConfirmDialog
        open={Boolean(freezeTarget)}
        title="立即冻结账号并全链路吊销"
        description={`冻结 @${freezeTarget?.username} 将在 1 秒内吊销其所有浏览器会话与 PAT、推送吊销至 agent-platform / filebase / mem0，并自动暂停其运行中的沙箱与关闭 Bifrost Virtual Key。`}
        expectedText={freezeTarget?.username ?? ""}
        confirmLabel="确认冻结并 4 路吊销"
        busy={busy}
        onCancel={() => setFreezeTarget(null)}
        onConfirm={handleFreeze}
      />
    </div>
  );
}
