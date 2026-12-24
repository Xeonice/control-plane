import React, { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, clearTokens, getAccessToken, type MeContext, type SystemMeta } from "./lib/api";
import { Shell, type NavTab } from "./components/Shell";
import { LoginPage, redirectWithCpToken, resolveSafeRedirectUrl } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { OrgPage } from "./pages/OrgPage";
import { PrincipalsPage } from "./pages/PrincipalsPage";
import { RbacPage } from "./pages/RbacPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { BifrostPage } from "./pages/BifrostPage";
import { AuditPage } from "./pages/AuditPage";
import { CredentialsPage } from "./pages/CredentialsPage";

const VALID_TABS: NavTab[] = [
  "overview",
  "org",
  "principals",
  "rbac",
  "policies",
  "bifrost",
  "audit",
  "credentials",
];

function initialTab(): NavTab {
  const hash = window.location.hash.replace(/^#\/?/, "") as NavTab;
  return VALID_TABS.includes(hash) ? hash : "overview";
}

export function App() {
  const qc = useQueryClient();
  const [hasToken, setHasToken] = useState<boolean>(() => Boolean(getAccessToken()));
  const [tab, setTab] = useState<NavTab>(initialTab);

  const { data: meta } = useQuery({
    queryKey: ["system-meta"],
    queryFn: () => apiFetch<SystemMeta>("/api/v1/system/meta", { skipAuth: true }),
  });

  const {
    data: me,
    isLoading: meLoading,
    isError: meError,
    refetch: refetchMe,
  } = useQuery({
    queryKey: ["me"],
    enabled: hasToken,
    retry: false,
    queryFn: () => apiFetch<MeContext>("/api/v1/auth/me"),
  });

  useEffect(() => {
    if (me && !me.must_change_password) {
      const target = resolveSafeRedirectUrl();
      const tok = getAccessToken();
      if (target && tok && window.location.pathname.startsWith("/login")) {
        redirectWithCpToken(target, tok);
      }
    }
  }, [me]);

  useEffect(() => {
    if (meError) {
      clearTokens();
      setHasToken(false);
    }
  }, [meError]);

  const selectTab = (next: NavTab) => {
    setTab(next);
    window.location.hash = `#/${next}`;
  };

  const handleLogout = async () => {
    const rt = localStorage.getItem("cp_refresh_token");
    if (rt) {
      try {
        await apiFetch("/api/v1/auth/logout", {
          method: "POST",
          body: JSON.stringify({ refresh_token: rt }),
        });
      } catch {
        // ignore logout error
      }
    }
    clearTokens();
    qc.clear();
    setHasToken(false);
  };

  if (!hasToken) {
    return (
      <LoginPage
        meta={meta ?? null}
        onSignedIn={(mustChange) => {
          setHasToken(true);
          if (mustChange) selectTab("credentials");
          else selectTab("overview");
        }}
      />
    );
  }

  if (meLoading || !me) {
    return (
      <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", color: "var(--ah-text-muted)" }}>
        正在校验 Ed25519 会话凭据...
      </div>
    );
  }

  return (
    <Shell activeTab={tab} onSelectTab={selectTab} me={me} meta={meta ?? null} onLogout={handleLogout}>
      {tab === "overview" && <OverviewPage onNavigate={selectTab} />}
      {tab === "org" && <OrgPage />}
      {tab === "principals" && <PrincipalsPage />}
      {tab === "rbac" && <RbacPage />}
      {tab === "policies" && <PoliciesPage />}
      {tab === "bifrost" && <BifrostPage />}
      {tab === "audit" && <AuditPage />}
      {tab === "credentials" && <CredentialsPage me={me} onPasswordChanged={() => refetchMe()} />}
    </Shell>
  );
}
