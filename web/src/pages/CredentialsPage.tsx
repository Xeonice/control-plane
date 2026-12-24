import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, KeyRound, Plus, RefreshCw, Shield, Trash2 } from "lucide-react";
import { apiFetch, type MeContext } from "../lib/api";

export function CredentialsPage({
  me,
  onPasswordChanged,
}: {
  me: MeContext;
  onPasswordChanged: () => void;
}) {
  const qc = useQueryClient();
  const [patName, setPatName] = useState("");
  const [patOnce, setPatOnce] = useState<string | null>(null);
  const [vkOnce, setVkOnce] = useState<string | null>(null);

  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [mfaSecret, setMfaSecret] = useState<{ secret_base32: string; otpauth_uri: string } | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const { data: patsData } = useQuery({
    queryKey: ["pats"],
    queryFn: () => apiFetch<{ items: any[] }>("/api/v1/auth/pats"),
  });

  const { data: myVk, refetch: refetchVk } = useQuery({
    queryKey: ["my-vk"],
    queryFn: () => apiFetch<any>("/api/v1/bifrost/my-vk"),
  });

  const { data: mcpOauth } = useQuery({
    queryKey: ["mcp-oauth-status"],
    queryFn: () => apiFetch<any>("/api/v1/bifrost/mcp-oauth/status"),
  });

  const handleCreatePat = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      const res = await apiFetch<{ token_once: string }>("/api/v1/auth/pats", {
        method: "POST",
        body: JSON.stringify({ name: patName, expires_in_days: 90 }),
      });
      setPatOnce(res.token_once);
      setPatName("");
      qc.invalidateQueries({ queryKey: ["pats"] });
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const handleRotateVk = async () => {
    setErr(null);
    try {
      const res = await apiFetch<any>("/api/v1/bifrost/my-vk/rotate", { method: "POST" });
      if (res.plaintext_once) setVkOnce(res.plaintext_once);
      setMsg("已轮换个人 CLI Bifrost Virtual Key（旧 Key 已自动禁用）");
      refetchVk();
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const handleChangePw = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      await apiFetch("/api/v1/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ current_password: curPw, new_password: newPw }),
      });
      setCurPw("");
      setNewPw("");
      setMsg("密码已更新");
      onPasswordChanged();
    } catch (e: any) {
      setErr(e.message);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div>
        <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600 }}>我的凭据与账号安全</h1>
        <p style={{ margin: "4px 0 0", fontSize: 13, color: "var(--ah-text-muted)" }}>
          自助管理个人访问令牌 (PAT)、个人 CLI Bifrost Virtual Key、密码与 TOTP 双因素认证 (MFA)
        </p>
      </div>

      {me.must_change_password && (
        <div style={{ padding: "12px 14px", borderRadius: 8, background: "var(--ah-status-warning-bg)", color: "var(--ah-status-warning-fg)", fontSize: 13 }}>
          当前账号为冷启动一次性密码，建议立即在下方修改为强密码。
        </div>
      )}
      {err && (
        <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--ah-status-danger-bg)", color: "var(--ah-status-danger-fg)", fontSize: 13 }}>
          {err}
        </div>
      )}
      {msg && (
        <div className="ah-panel" style={{ padding: "10px 14px", fontSize: 13, display: "flex", alignItems: "center", gap: 8 }}>
          <CheckCircle2 size={15} style={{ color: "var(--ah-status-success-fg)" }} />
          <span>{msg}</span>
        </div>
      )}

      {/* Personal CLI Bifrost VK */}
      <div className="ah-panel" style={{ padding: 18 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
          <div>
            <div style={{ fontWeight: 600, fontSize: 14 }}>个人 CLI Bifrost Virtual Key（供本机 Claude Code / Codex / Cursor）</div>
            <div className="font-mono-num" style={{ fontSize: 12, color: "var(--ah-text-muted)", marginTop: 4 }}>
              对象 ID: {myVk?.bifrost_object_id ?? "—"} · 前缀: {myVk?.prefix ? `${myVk.prefix}••••` : "尚未生成"}
            </div>
          </div>
          <button type="button" className="ah-btn ah-btn-primary ah-btn-sm" onClick={handleRotateVk}>
            <RefreshCw size={13} />
            <span>无感轮换个人 VK</span>
          </button>
        </div>
        {(vkOnce || myVk?.plaintext_once) && (
          <div style={{ marginTop: 12, padding: 12, borderRadius: 8, background: "var(--ah-status-success-bg)", color: "var(--ah-status-success-fg)" }}>
            <div style={{ fontSize: 12, fontWeight: 600 }}>明文 Virtual Key（仅展示一次，请立即复制到本地 CLI 配置）：</div>
            <code className="font-mono-num" style={{ fontSize: 13, wordBreak: "break-all" }}>
              {vkOnce ?? myVk?.plaintext_once}
            </code>
          </div>
        )}
      </div>

      {/* Personal SaaS MCP OAuth (per_user_oauth via vk_user_mcp) */}
      <div className="ah-panel" style={{ padding: 18 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 10 }}>
          <div>
            <div style={{ fontWeight: 600, fontSize: 14 }}>个人 SaaS MCP OAuth 授权（Notion / Vercel / Cloudflare）</div>
            <div style={{ fontSize: 12, color: "var(--ah-text-muted)", marginTop: 2 }}>
              绑定个人跨沙箱 MCP 主 VK（<code className="font-mono-num">vk_user_mcp</code>）：一次授权后跨全部项目沙箱与本机 CLI 免重复登录，彼此严格隔离
            </div>
          </div>
          <span className="ah-badge ah-badge-info font-mono-num">per_user_oauth</span>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {(mcpOauth?.saas_clients ?? ["Notion", "Vercel", "Cloudflare"]).map((client: string) => (
            <button
              key={client}
              type="button"
              className="ah-btn ah-btn-secondary ah-btn-sm"
              onClick={async () => {
                setErr(null);
                try {
                  const res = await apiFetch<any>(`/api/v1/bifrost/mcp-oauth/${encodeURIComponent(client)}/authorize`, {
                    method: "POST",
                  });
                  const authUrl = res?.flow_start_url || res?.oauth?.authorize_url || res?.oauth?.url;
                  if (authUrl) window.open(authUrl, "_blank", "noopener,noreferrer");
                  else setMsg(`已通过 ${res.upstream_endpoint ?? "/api/mcp/sessions/connect"} 发起 ${client} per_user_oauth 授权（vk=${res.virtual_key_id}）`);
                } catch (e: any) {
                  setErr(`发起 ${client} 授权失败：${e.message}`);
                }
              }}
            >
              授权连接 {client}
            </button>
          ))}
        </div>
      </div>

      {/* Personal Access Tokens */}
      <div className="ah-panel" style={{ padding: 18, display: "flex", flexDirection: "column", gap: 12 }}>
        <div style={{ fontWeight: 600, fontSize: 14, display: "flex", alignItems: "center", gap: 8 }}>
          <KeyRound size={15} />
          <span>个人访问令牌 (PAT)</span>
        </div>
        <form onSubmit={handleCreatePat} style={{ display: "flex", gap: 8, maxWidth: 480 }}>
          <input
            className="ah-input"
            placeholder="令牌用途说明，例如 macbook-cli"
            value={patName}
            onChange={(e) => setPatName(e.target.value)}
            required
          />
          <button type="submit" className="ah-btn ah-btn-primary">
            <Plus size={14} />
            <span>生成 PAT</span>
          </button>
        </form>
        {patOnce && (
          <div style={{ padding: 12, borderRadius: 8, background: "var(--ah-status-success-bg)", color: "var(--ah-status-success-fg)" }}>
            <div style={{ fontSize: 12, fontWeight: 600 }}>新生成的 PAT（仅展示一次）：</div>
            <code className="font-mono-num" style={{ fontSize: 13, wordBreak: "break-all" }}>{patOnce}</code>
          </div>
        )}
        <table className="ah-table">
          <thead>
            <tr>
              <th>名称</th>
              <th>前缀</th>
              <th>状态</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {(patsData?.items ?? []).map((t: any) => (
              <tr key={t.id}>
                <td>{t.name}</td>
                <td className="font-mono-num">{t.token_prefix}••••</td>
                <td>
                  <span className={`ah-badge ${t.revoked_at ? "ah-badge-danger" : "ah-badge-success"}`}>
                    {t.revoked_at ? "已吊销" : "有效"}
                  </span>
                </td>
                <td>
                  {!t.revoked_at && (
                    <button
                      type="button"
                      className="ah-btn ah-btn-secondary ah-btn-sm"
                      onClick={async () => {
                        await apiFetch(`/api/v1/auth/pats/${t.id}`, { method: "DELETE" });
                        qc.invalidateQueries({ queryKey: ["pats"] });
                      }}
                    >
                      <Trash2 size={12} />
                      <span>吊销</span>
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Password & MFA Grid */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 14 }}>
        <form onSubmit={handleChangePw} className="ah-panel" style={{ padding: 18, display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ fontWeight: 600, fontSize: 14 }}>修改本地密码</div>
          <input
            type="password"
            className="ah-input"
            placeholder="当前密码"
            value={curPw}
            onChange={(e) => setCurPw(e.target.value)}
            required
          />
          <input
            type="password"
            className="ah-input"
            placeholder="新密码（至少 8 位）"
            value={newPw}
            onChange={(e) => setNewPw(e.target.value)}
            required
          />
          <button type="submit" className="ah-btn ah-btn-primary">更新密码</button>
        </form>

        <div className="ah-panel" style={{ padding: 18, display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div style={{ fontWeight: 600, fontSize: 14, display: "flex", alignItems: "center", gap: 6 }}>
              <Shield size={15} />
              <span>TOTP 双因素认证 (MFA)</span>
            </div>
            <span className={`ah-badge ${me.mfa_enabled ? "ah-badge-success" : "ah-badge-neutral"}`}>
              {me.mfa_enabled ? "已开启" : "未开启"}
            </span>
          </div>
          {!mfaSecret ? (
            <button
              type="button"
              className="ah-btn ah-btn-secondary"
              onClick={async () => {
                const res = await apiFetch<{ secret_base32: string; otpauth_uri: string }>(
                  "/api/v1/auth/mfa/setup",
                  { method: "POST" }
                );
                setMfaSecret(res);
              }}
            >
              {me.mfa_enabled ? "重新配置 TOTP 密钥" : "开启 TOTP MFA"}
            </button>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 12, color: "var(--ah-text-muted)" }}>请在 1Password / Authenticator 中录入以下密钥：</div>
              <code className="font-mono-num" style={{ padding: 8, borderRadius: 6, background: "var(--ah-bg-subtle)", fontSize: 12 }}>
                {mfaSecret.secret_base32}
              </code>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  className="ah-input font-mono-num"
                  placeholder="输入 6 位动态码验证"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                />
                <button
                  type="button"
                  className="ah-btn ah-btn-primary"
                  onClick={async () => {
                    try {
                      const res = await apiFetch<{ recovery_codes: string[] }>("/api/v1/auth/mfa/enable", {
                        method: "POST",
                        body: JSON.stringify({ totp_code: mfaCode }),
                      });
                      setRecoveryCodes(res.recovery_codes);
                      setMfaSecret(null);
                      onPasswordChanged();
                    } catch (e: any) {
                      setErr(e.message);
                    }
                  }}
                >
                  验证启用
                </button>
              </div>
            </div>
          )}
          {recoveryCodes && (
            <div style={{ padding: 10, borderRadius: 8, background: "var(--ah-bg-subtle)", fontSize: 12 }}>
              <div style={{ fontWeight: 600, marginBottom: 4 }}>一次性应急恢复码（请妥善离线保存）：</div>
              <div className="font-mono-num" style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4 }}>
                {recoveryCodes.map((c) => (
                  <span key={c}>{c}</span>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
