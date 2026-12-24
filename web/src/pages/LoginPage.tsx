import React, { useState } from "react";
import { KeyRound, ShieldAlert } from "lucide-react";
import { apiFetch, setTokens, type SystemMeta } from "../lib/api";
import { KijunMark } from "../components/Shell";

export function resolveSafeRedirectUrl(): string | null {
  try {
    const params = new URLSearchParams(window.location.search);
    const raw = params.get("redirect");
    if (!raw) return null;
    const parsed = new URL(raw, window.location.origin);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export function redirectWithCpToken(targetUrl: string, accessToken: string) {
  const url = new URL(targetUrl);
  // Deliver via URL fragment `#cp_token=...` so tokens never leak into proxy logs or Referer headers
  const hashParams = new URLSearchParams(url.hash.startsWith("#") ? url.hash.slice(1) : "");
  hashParams.set("cp_token", accessToken);
  url.hash = `#${hashParams.toString()}`;
  window.location.replace(url.toString());
}

export function LoginPage({
  meta,
  onSignedIn,
}: {
  meta: SystemMeta | null;
  onSignedIn: (mustChangePassword: boolean) => void;
}) {
  const redirectTarget = resolveSafeRedirectUrl();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const resp = await apiFetch<{
        mfa_required: boolean;
        must_change_password: boolean;
        access_token?: string;
        refresh_token?: string;
      }>("/api/v1/auth/login", {
        method: "POST",
        skipAuth: true,
        body: JSON.stringify({
          username,
          password,
          totp_code: mfaRequired ? totpCode : undefined,
        }),
      });
      if (resp.mfa_required) {
        setMfaRequired(true);
        return;
      }
      if (resp.access_token && resp.refresh_token) {
        setTokens(resp.access_token, resp.refresh_token);
        if (redirectTarget && !resp.must_change_password) {
          redirectWithCpToken(redirectTarget, resp.access_token);
          return;
        }
        onSignedIn(resp.must_change_password);
      }
    } catch (err: any) {
      setError(err?.message ?? "登录失败，请检查用户名与密码");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      style={{
        minHeight: "100vh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: 20,
        background: "var(--ah-bg-canvas)",
      }}
    >
      <div className="ah-panel" style={{ width: "min(410px, 100%)", padding: 28 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 20 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <KijunMark />
            <div>
              <div style={{ fontSize: 16, fontWeight: 600 }}>Kijun Control Plane</div>
              <div style={{ fontSize: 12, color: "var(--ah-text-muted)" }}>
                统一身份、RBAC 权限与网关管控台
              </div>
            </div>
          </div>
          <span className="ah-badge ah-badge-neutral font-mono-num">{meta?.env_label ?? "LOCAL"}</span>
        </div>

        {error && (
          <div
            style={{
              display: "flex",
              alignItems: "flex-start",
              gap: 8,
              padding: "10px 12px",
              borderRadius: 8,
              background: "var(--ah-status-danger-bg)",
              color: "var(--ah-status-danger-fg)",
              fontSize: 13,
              marginBottom: 16,
            }}
          >
            <ShieldAlert size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div>
            <label htmlFor="cp-username" style={{ display: "block", fontSize: 12, fontWeight: 500, marginBottom: 6 }}>
              用户名
            </label>
            <input
              id="cp-username"
              className="ah-input font-mono-num"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              required
            />
          </div>

          <div>
            <label htmlFor="cp-password" style={{ display: "block", fontSize: 12, fontWeight: 500, marginBottom: 6 }}>
              密码（Argon2id 校验）
            </label>
            <input
              id="cp-password"
              type="password"
              className="ah-input"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </div>

          {mfaRequired && (
            <div>
              <label htmlFor="cp-totp" style={{ display: "block", fontSize: 12, fontWeight: 500, marginBottom: 6 }}>
                TOTP 6 位动态验证码 / 恢复码
              </label>
              <input
                id="cp-totp"
                className="ah-input font-mono-num"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="例如 123456"
                autoFocus
                required
              />
            </div>
          )}

          <button type="submit" className="ah-btn ah-btn-primary" style={{ marginTop: 4 }} disabled={loading}>
            <KeyRound size={15} />
            <span>{loading ? "正在签发 Ed25519 令牌..." : mfaRequired ? "验证 MFA 并登录" : "登录管控台"}</span>
          </button>
        </form>

        {meta && meta.enabled_idps.length > 0 && (
          <div style={{ marginTop: 20, paddingTop: 16, borderTop: "1px solid var(--ah-border-subtle)" }}>
            <div style={{ fontSize: 12, color: "var(--ah-text-muted)", marginBottom: 8 }}>企业单点登录（SSO）</div>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {meta.enabled_idps.map((idp) => (
                <button
                  key={idp.slug}
                  type="button"
                  className="ah-btn ah-btn-secondary"
                  onClick={async () => {
                    try {
                      const res = await apiFetch<{ authorize_url: string }>(
                        `/api/v1/auth/sso/${encodeURIComponent(idp.slug)}/authorize?redirect_uri=${encodeURIComponent(window.location.origin)}`,
                        { skipAuth: true }
                      );
                      window.location.href = res.authorize_url;
                    } catch (err: any) {
                      setError(err?.message ?? "无法发起 SSO 跳转");
                    }
                  }}
                >
                  使用 {idp.display_name} ({idp.protocol.toUpperCase()}) 登录
                </button>
              ))}
            </div>
          </div>
        )}

        <div style={{ marginTop: 18, fontSize: 11.5, color: "var(--ah-text-muted)", lineHeight: 1.6 }}>
          连续 5 次密码错误将自动锁定 15 分钟。登录即统一授权访问下辖 agent-platform、filebase、mem0 与 bifrost。
        </div>
      </div>
    </div>
  );
}
