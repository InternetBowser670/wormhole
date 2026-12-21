"use client";

import Link from "next/link";
import { useEffect, useState, useSyncExternalStore } from "react";
import { GoogleSignIn } from "@/components/google-sign-in";
import { CopyIcon, RefreshIcon } from "@/components/icons";
import {
  authErrorMessage,
  fetchDashboardSession,
  postDashboardAction,
  rotateEmbedderSecret,
  type DashboardSessionPayload,
} from "@/lib/dashboard";
import { VERSION } from "@/lib/release";
import {
  createBrowserWalletSigner,
  createDevSigner,
  hasBrowserWallet,
  performTopup,
} from "@/lib/x402";

const numberFormat = new Intl.NumberFormat("en-US");

function buildAgentSetupPrompt(origin: string) {
  const cleanOrigin = origin.replace(/\/$/, "");
  return `Integrate Wormhole (${VERSION}) into this repository.

If you have web access, read the complete docs first: https://wormhole.internetbowser.com/llms-full.txt
Follow the exact Wormhole API contract strictly:
- API origin env var: WORMHOLE_API_ORIGIN (default ${cleanOrigin}, strip trailing slash).
- API secret env var: WORMHOLE_API_SECRET (format whk_...). Server-only: never expose in client bundles, NEXT_PUBLIC_* / VITE_*, static HTML, or git.
- Create end user: POST <origin>/v1/users with Authorization: Bearer <secret> and JSON {"remainingBytes": 10485760} -> HTTP 201 {"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}.
- Mint browse session: POST <origin>/v1/sessions with Authorization: Bearer <secret> and JSON {"userId":"usr_...","ttlSeconds":3600} -> HTTP 201 {"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"<origin>/frame/?token=<token>","tunnelUrl":"wss://<host>/t/<token>"}.
- By default, iframeUrl runs Wormhole v2 (encrypted byte tunnel /t/<token>/... with browser-side TLS, HTML/CSS/JS rewriting, proxied WebSockets, OAuth popups and external Google sign-in, and Service Worker; pass ?transport=v1 for server-side HTML/CSS fallback).
- Operator billing (free 10 min / 40 MB Operator Trial, then $12 / 200 GB and $0.03 / GB overage via x402 POST /v1/topup) is managed by the site operator in /dashboard. Never put payment signing or secrets in end-user bundles.

Tasks:
1. Detect this repo's stack (Next.js, Express, Python, Go, or static site needing a serverless Worker/Function) and follow existing conventions.
2. Add a server-only endpoint that persists one usr_... ID per visitor/account (re-creating on 404), mints a 1-hour browse session via POST /v1/sessions, and returns ONLY { iframeUrl, expiresAt, expiresIn } with Cache-Control: no-store.
3. Render <WormholeFrame sessionUrl={session.iframeUrl} title="Browse" /> (strictly { sessionUrl, title } -> <iframe src={sessionUrl} title={title} />) or an <iframe> in a sized container with loading, error, and session-refresh controls.
4. Update .env.example (never commit real secrets), verify zero client-side secret leakage, and run typecheck/lint/tests.`;
}

function buildQuickStartSnippet(origin: string) {
  const cleanOrigin = origin.replace(/\/$/, "");
  return `// 1. Create an end user (server-side)
const user = await fetch("${cleanOrigin}/v1/users", {
  method: "POST",
  headers: {
    Authorization: "Bearer <secret>",
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ remainingBytes: 1048576 }),
}).then((r) => r.json());

// 2. Mint a browse session (server-side)
const session = await fetch("${cleanOrigin}/v1/sessions", {
  method: "POST",
  headers: {
    Authorization: "Bearer <secret>",
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ userId: user.id }),
}).then((r) => r.json());

// 3. Render in React
<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />`;
}

function buildPathRewriteSnippet(origin: string, rawPrefix: string) {
  const cleanOrigin = origin.replace(/\/$/, "");
  const cleanPrefix = rawPrefix.trim()
    ? (rawPrefix.trim().startsWith("/") ? rawPrefix.trim() : `/${rawPrefix.trim()}`).replace(/\/+$/, "")
    : "/portal";
  return `// vercel.json (zero-code path rewrite, no Wormhole DNS/CNAME exposed)
{
  "rewrites": [
    {
      "source": "${cleanPrefix}/:path*",
      "destination": "${cleanOrigin}/:path*"
    }
  ]
}

# Netlify _redirects equivalent:
# ${cleanPrefix}/*  ${cleanOrigin}/:splat  200`;
}

export function EmbedderDashboard({ origin }: { origin: string }) {
  const [session, setSession] = useState<DashboardSessionPayload | null>(null);
  const [loading, setLoading] = useState(Boolean(origin));
  const [refreshing, setRefreshing] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [rotatingSecret, setRotatingSecret] = useState(false);
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const [secretError, setSecretError] = useState("");
  const [copyStatus, setCopyStatus] = useState("");
  const [snippetCopyStatus, setSnippetCopyStatus] = useState("");
  const [agentPromptStatus, setAgentPromptStatus] = useState("");
  const [domainMode, setDomainMode] = useState<"subdomain" | "path_rewrite">("subdomain");
  const [domainHost, setDomainHost] = useState("");
  const [domainPrefix, setDomainPrefix] = useState("");
  const [domainEncodeTargets, setDomainEncodeTargets] = useState(false);
  const [savingDomain, setSavingDomain] = useState(false);
  const [verifyingDomainHost, setVerifyingDomainHost] = useState<string | null>(null);
  const [mutatingDomainHost, setMutatingDomainHost] = useState<string | null>(null);
  const [domainStatus, setDomainStatus] = useState("");
  const [domainError, setDomainError] = useState("");
  const [topupPlan, setTopupPlan] = useState<"operator" | "overage">("operator");
  const [topupGigabytes, setTopupGigabytes] = useState("1");
  const [toppingUp, setToppingUp] = useState(false);
  const [topupStatus, setTopupStatus] = useState("");
  const [topupError, setTopupError] = useState("");
  const [topupTx, setTopupTx] = useState("");
  const [startingTrial, setStartingTrial] = useState(false);
  const walletAvailable = useSyncExternalStore(
    (onStoreChange) => {
      window.addEventListener("ethereum#initialized", onStoreChange);
      return () => window.removeEventListener("ethereum#initialized", onStoreChange);
    },
    () => hasBrowserWallet(),
    () => false,
  );
  const [trialError, setTrialError] = useState("");
  const [error, setError] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);

  function syncDomainForm(next: DashboardSessionPayload) {
    if (!next.signedIn) return;
    const list = next.embedder.customDomains ?? [];
    if (list.length === 0) {
      const cd = next.embedder.customDomain;
      if (cd && (cd.mode === "path_rewrite" || cd.mode === "subdomain")) {
        setDomainMode(cd.mode);
        setDomainHost(cd.host);
        setDomainPrefix(cd.prefix);
        setDomainEncodeTargets(cd.encodeTargets);
      }
    }
  }

  async function onRefresh() {
    if (!origin) return;
    setRefreshing(true);
    try {
      const next = await fetchDashboardSession(origin);
      setSession(next);
      syncDomainForm(next);
      setError("");
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not reach the Wormhole API server.",
      );
    } finally {
      setRefreshing(false);
    }
  }

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const code = params.get("auth_error");
    if (code) {
      params.delete("auth_error");
      const nextUrl =
        window.location.pathname +
        (params.toString() ? `?${params.toString()}` : "") +
        window.location.hash;
      window.history.replaceState(null, "", nextUrl);
    }

    if (!origin) return;
    const controller = new AbortController();
    fetchDashboardSession(origin, controller.signal)
      .then((next) => {
        if (code) setAuthError(authErrorMessage(code));
        setSession(next);
        syncDomainForm(next);
        setError("");
      })
      .catch((err: unknown) => {
        if (err instanceof Error && err.name === "AbortError") return;
        if (code) setAuthError(authErrorMessage(code));
        setError(
          err instanceof Error
            ? err.message
            : "Could not reach the Wormhole API server.",
        );
      })
      .finally(() => {
        setLoading(false);
      });
    return () => controller.abort();
  }, [origin]);

  async function onSignOut() {
    if (!session || !session.signedIn || !origin) return;
    setSigningOut(true);
    const result = await postDashboardAction(origin, "/dashboard/logout", {
      csrf: session.csrf,
    });
    setSigningOut(false);
    if (!result.ok) {
      setError(result.error);
      return;
    }
    setError("");
    setAuthError(null);
    setRevealedSecret(null);
    setSecretError("");
    setCopyStatus("");
    setDomainStatus("");
    setDomainError("");
    setTrialError("");
    setSession(result.session);
  }

  async function onStartTrial() {
    if (!session || !session.signedIn || !origin) return;
    setStartingTrial(true);
    setTrialError("");
    const result = await postDashboardAction(origin, "/dashboard/trial", {
      csrf: session.csrf,
    });
    setStartingTrial(false);
    if (!result.ok) {
      setTrialError(result.error);
      return;
    }
    setSession(result.session);
    syncDomainForm(result.session);
  }

  function onSelectDomainMode(nextMode: "subdomain" | "path_rewrite") {
    setDomainMode(nextMode);
    setDomainError("");
    setDomainStatus("");
    if (nextMode === "path_rewrite") {
      setDomainEncodeTargets(true);
      if (!domainPrefix) setDomainPrefix("/portal");
    } else {
      if (domainPrefix === "/portal") setDomainPrefix("");
      setDomainEncodeTargets(false);
    }
  }

  async function onSaveCustomDomain(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!session || !session.signedIn || !origin) return;
    const submittedHost = domainHost.trim();
    setSavingDomain(true);
    setDomainError("");
    setDomainStatus("");
    const result = await postDashboardAction(origin, "/dashboard/domains", {
      csrf: session.csrf,
      action: "save",
      mode: domainMode,
      host: submittedHost,
      prefix: domainPrefix.trim(),
      encodeTargets: domainEncodeTargets ? "1" : "0",
    });
    setSavingDomain(false);
    if (!result.ok) {
      setDomainError(result.error);
      return;
    }
    setSession(result.session);
    setDomainHost("");
    if (domainMode === "subdomain") setDomainPrefix("");
    const saved =
      result.session.signedIn
        ? (result.session.embedder.customDomains ?? []).find(
            (d) => d.host.toLowerCase() === submittedHost.toLowerCase(),
          ) ?? result.session.embedder.customDomain
        : undefined;
    setDomainStatus(
      saved?.verified
        ? `Updated ${saved.host}.`
        : `Added ${saved?.host ?? submittedHost}. Complete DNS TXT or HTTP challenge verification below to activate.`,
    );
  }

  async function onRemoveCustomDomain(host: string) {
    if (!session || !session.signedIn || !origin) return;
    setMutatingDomainHost(host);
    setDomainError("");
    setDomainStatus("");
    const result = await postDashboardAction(origin, "/dashboard/domain", {
      csrf: session.csrf,
      action: "remove",
      host,
    });
    setMutatingDomainHost(null);
    if (!result.ok) {
      setDomainError(result.error);
      return;
    }
    setSession(result.session);
    setDomainStatus(`Removed ${host}.`);
  }

  async function onSetDefaultCustomDomain(host: string) {
    if (!session || !session.signedIn || !origin) return;
    setMutatingDomainHost(host);
    setDomainError("");
    setDomainStatus("");
    const result = await postDashboardAction(origin, "/dashboard/domain/default", {
      csrf: session.csrf,
      host,
    });
    setMutatingDomainHost(null);
    if (!result.ok) {
      setDomainError(result.error);
      return;
    }
    setSession(result.session);
    setDomainStatus(`Set ${host} as your default domain for POST /v1/sessions when host is omitted.`);
  }

  async function onClearCustomDomain() {
    if (!session || !session.signedIn || !origin) return;
    setSavingDomain(true);
    setDomainError("");
    setDomainStatus("");
    const result = await postDashboardAction(origin, "/dashboard/domain", {
      csrf: session.csrf,
      action: "clear",
    });
    setSavingDomain(false);
    if (!result.ok) {
      setDomainError(result.error);
      return;
    }
    setSession(result.session);
    setDomainHost("");
    setDomainPrefix("");
    setDomainEncodeTargets(false);
    setDomainStatus("Cleared all custom domains and reverted to Wormhole default origin.");
  }

  async function onVerifyCustomDomain(host: string, method: "auto" | "dns" | "http") {
    if (!session || !session.signedIn || !origin) return;
    setVerifyingDomainHost(host);
    setDomainError("");
    setDomainStatus("");
    const result = await postDashboardAction(origin, "/dashboard/domain/verify", {
      csrf: session.csrf,
      host,
      method,
    });
    setVerifyingDomainHost(null);
    if (!result.ok) {
      setDomainError(result.error);
      return;
    }
    setSession(result.session);
    setDomainStatus(`Verified ${host}. You can now mint sessions for it via POST /v1/sessions.`);
  }

  async function onRotateSecret() {
    if (!session || !session.signedIn || !origin) return;
    setRotatingSecret(true);
    setSecretError("");
    setCopyStatus("");
    const result = await rotateEmbedderSecret(origin, session.csrf);
    setRotatingSecret(false);
    if (!result.ok) {
      setSecretError(result.error);
      return;
    }
    setRevealedSecret(result.secret);
    setSession(result.session);
  }

  async function onCopySecret() {
    if (!revealedSecret) return;
    try {
      await navigator.clipboard.writeText(revealedSecret);
      setCopyStatus("Copied to clipboard.");
    } catch {
      setCopyStatus("Clipboard access failed. Select the secret and copy it.");
    }
  }

  async function onCopySnippet() {
    try {
      await navigator.clipboard.writeText(buildQuickStartSnippet(origin));
      setSnippetCopyStatus("Snippet copied.");
    } catch {
      setSnippetCopyStatus("Clipboard access failed. Select the snippet and copy it.");
    }
  }

  async function onTopup(mode: "wallet" | "dev") {
    if (!session || !session.signedIn || !origin) return;
    setToppingUp(true);
    setTopupError("");
    setTopupStatus("");
    setTopupTx("");
    try {
      const signer = mode === "wallet" ? createBrowserWalletSigner() : createDevSigner();
      const gb = Math.max(1, Math.min(10000, parseInt(topupGigabytes, 10) || 1));
      const res = await performTopup({
        origin,
        plan: topupPlan,
        gigabytes: gb,
        csrf: session.csrf,
        signer,
      });
      if (!res.ok) {
        setTopupError(res.error);
        return;
      }
      const credited = res.body?.creditedBytes ?? 0;
      const tx = res.paymentResponse.transaction;
      setTopupTx(tx);
      setTopupStatus(
        `Credited ${numberFormat.format(credited)} B via ${res.paymentResponse.network} (payer ${res.paymentResponse.payer || signer.address || "wallet"}).`,
      );
      const refreshed = await fetchDashboardSession(origin);
      setSession(refreshed);
    } catch (err) {
      setTopupError(err instanceof Error ? err.message : "Top-up failed.");
    } finally {
      setToppingUp(false);
    }
  }

  async function onCopyAgentPrompt() {
    try {
      await navigator.clipboard.writeText(buildAgentSetupPrompt(origin));
      setAgentPromptStatus(
        "Agent prompt copied. Paste it into Claude Code, Codex, Cursor, Windsurf, or Antigravity.",
      );
    } catch {
      setAgentPromptStatus(
        "Clipboard access failed. Open AI Agent Setup to copy the prompt.",
      );
    }
  }

  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">Dashboard</p>
          <h1>Embedder dashboard</h1>
          <p className="lede">
            Embedders sign in with Google. A successful sign-in stores your
            Google subject, email, and display name in the Wormhole ledger.
          </p>
          <p className="aside">
            Visitors are not accounts and do not get a password.{" "}
            {session?.signedIn && session.billing?.enabled === false
              ? "x402 billing is currently disabled on this server."
              : "Operators can top up byte balance via x402 (POST /v1/topup) when billing is enabled on the backend."}{" "}
            Admin controls are separated on the admin dashboard and available
            only to accounts listed in the <code>admins</code> table.
          </p>
        </header>

        <hr className="section-rule" />

        {authError ? (
          <section className="surface-card" role="alert">
            <div className="card-head">
              <h2>Sign-in did not complete</h2>
              <span className="status-chip" data-tone="bad">
                Error
              </span>
            </div>
            <p className="aside">{authError}</p>
          </section>
        ) : null}

        {!origin ? (
          <section className="surface-card restricted-card">
            <div className="card-head">
              <h2>Backend not configured</h2>
              <span className="status-chip" data-tone="muted">
                Unconfigured
              </span>
            </div>
            <p className="aside">
              Set <code>NEXT_PUBLIC_BACKEND_ORIGIN</code> to connect this
              dashboard to a Wormhole server.
            </p>
          </section>
        ) : error ? (
          <section className="surface-card restricted-card" role="alert">
            <div className="card-head">
              <h2>Could not load dashboard</h2>
              <span className="status-chip" data-tone="bad">
                Unavailable
              </span>
            </div>
            <p className="aside">{error}</p>
            <div className="actions">
              <button
                type="button"
                className="button primary"
                disabled={refreshing}
                onClick={() => void onRefresh()}
              >
                <RefreshIcon spinning={refreshing} />
                <span>{refreshing ? "Retrying…" : "Try again"}</span>
              </button>
              <Link className="button" href="/status">
                Check API status
              </Link>
            </div>
          </section>
        ) : session && session.signedIn ? (
          <>
            <section
              className="surface-card"
              aria-labelledby="identity-heading"
            >
              <div className="card-head">
                <h2 id="identity-heading">Signed-in embedder</h2>
                <div className="row-actions">
                  <span className="status-chip" data-tone="ok">
                    Signed in
                  </span>
                  {session.embedder.admin ? (
                    <span className="status-chip" data-tone="on">
                      Admin
                    </span>
                  ) : null}
                </div>
              </div>
              <dl className="dash-fields">
                <dt>Email</dt>
                <dd id="embedder-email">{session.embedder.email || "-"}</dd>
                <dt>Name</dt>
                <dd id="embedder-name">{session.embedder.name || "-"}</dd>
                <dt>Subject</dt>
                <dd id="embedder-subject">
                  <code>{session.embedder.subject}</code>
                </dd>
                <dt>Unlimited embed</dt>
                <dd>
                  <span
                    className="status-chip"
                    data-tone={session.embedder.unlimited ? "on" : "muted"}
                  >
                    {session.embedder.unlimited ? "On" : "Off"}
                  </span>
                </dd>
                <dt>Balance</dt>
                <dd className="nums">
                  {numberFormat.format(session.embedder.balance)} B
                </dd>
                <dt>Operator trial</dt>
                <dd>
                  {session.embedder.admin || session.embedder.unlimited ? (
                    <span className="status-chip" data-tone="ok">
                      Exempt
                    </span>
                  ) : session.embedder.balance > 0 ? (
                    <span className="status-chip" data-tone="ok">
                      Paid balance active
                    </span>
                  ) : session.embedder.trial?.active ? (
                    <span className="nums">
                      <span className="status-chip" data-tone="on">
                        Active
                      </span>{" "}
                      {numberFormat.format(session.embedder.trial.remainingBytes)} B
                      {" · "}
                      {session.embedder.trial.remainingSeconds}s remaining
                      {session.embedder.trial.mediaBlocked
                        ? " (audio/video off on v1)"
                        : ""}
                    </span>
                  ) : session.embedder.trial?.eligible ? (
                    <span>
                      <span className="status-chip" data-tone="on">
                        Eligible
                      </span>{" "}
                      {Math.round(
                        (session.embedder.trial.durationSeconds ?? 600) / 60,
                      )}{" "}
                      min or{" "}
                      {Math.round(
                        (session.embedder.trial.totalBytes ?? 40000000) /
                          1000000,
                      )}{" "}
                      MB (once per account
                      {session.embedder.trial.mediaBlocked
                        ? ", audio/video off on v1"
                        : ""}
                      )
                    </span>
                  ) : session.embedder.trial?.status === "expired" ? (
                    <span className="status-chip" data-tone="muted">
                      Expired
                    </span>
                  ) : session.embedder.trial?.status === "exhausted" ? (
                    <span className="status-chip" data-tone="muted">
                      Exhausted
                    </span>
                  ) : (
                    <span className="status-chip" data-tone="muted">
                      Unavailable
                    </span>
                  )}
                </dd>
              </dl>
              {trialError ? (
                <p className="row-status" role="alert">
                  {trialError}
                </p>
              ) : null}
              <div className="actions">
                {session.embedder.trial?.eligible &&
                !session.embedder.admin &&
                !session.embedder.unlimited &&
                session.embedder.balance === 0 ? (
                  <button
                    type="button"
                    className="button primary"
                    disabled={startingTrial}
                    onClick={() => void onStartTrial()}
                  >
                    {startingTrial ? "Starting trial…" : "Start free trial"}
                  </button>
                ) : null}
                {session.embedder.admin ? (
                  <Link className="button primary" href="/admin">
                    Open admin dashboard
                  </Link>
                ) : null}
                <button
                  type="button"
                  className="button"
                  disabled={refreshing}
                  onClick={() => void onRefresh()}
                >
                  <RefreshIcon spinning={refreshing} />
                  <span>{refreshing ? "Refreshing…" : "Refresh"}</span>
                </button>
                <button
                  type="button"
                  className="button"
                  disabled={signingOut}
                  onClick={() => void onSignOut()}
                >
                  {signingOut ? "Signing out…" : "Sign out"}
                </button>
              </div>
            </section>

            {session.billing?.enabled !== false ? (
              <section
                className="surface-card"
                id="topup"
                aria-labelledby="topup-heading"
              >
                <div className="card-head">
                  <h2 id="topup-heading">Bandwidth top-up (x402)</h2>
                  <span className="status-chip" data-tone="on">
                    {session.billing?.network ?? "eip155:84532"}
                  </span>
                </div>
                <p className="aside">
                  Trial allowance:{" "}
                  {Math.round((session.billing?.trialDurationSeconds ?? 600) / 60)}{" "}
                  minutes or{" "}
                  {Math.round((session.billing?.trialBytes ?? 40000000) / 1000000)}{" "}
                  MB (video/audio streams off, once per account). Operator plan:
                  $12 / month (200 GB included), then $0.03 / GB overage.
                </p>
                <dl className="dash-fields">
                  <dt>Facilitator</dt>
                  <dd>
                    {session.billing?.facilitatorMode === "remote"
                      ? "Remote x402 facilitator"
                      : "In-process dev facilitator (EIP-712 + secp256k1)"}
                  </dd>
                  <dt>Asset</dt>
                  <dd>
                    <code>{session.billing?.asset ?? "0x036CbD53842c5426634e7929541eC2318f3dCF7e"}</code>
                  </dd>
                  <dt>Payee</dt>
                  <dd>
                    <code>{session.billing?.payTo ?? "-"}</code>
                  </dd>
                  <dt>Quote credit</dt>
                  <dd className="nums">
                    {topupPlan === "operator"
                      ? `${numberFormat.format(session.billing?.creditBytes ?? 200004000000)} B (${session.billing?.amount ?? "12000000"} × ${numberFormat.format(session.billing?.bytesPerUnit ?? 16667)} B/unit)`
                      : `${numberFormat.format((session.billing?.overageCreditBytes ?? 1000020000) * Math.max(1, parseInt(topupGigabytes, 10) || 1))} B (${Math.max(1, parseInt(topupGigabytes, 10) || 1)} GB @ $0.03/GB)`}
                  </dd>
                </dl>
                <div className="domain-mode-tabs" role="group" aria-label="Top-up plan">
                  <button
                    type="button"
                    aria-pressed={topupPlan === "operator"}
                    className={
                      topupPlan === "operator"
                        ? "button compact primary"
                        : "button compact"
                    }
                    onClick={() => setTopupPlan("operator")}
                  >
                    Operator invoice ($12 / 200 GB)
                  </button>
                  <button
                    type="button"
                    aria-pressed={topupPlan === "overage"}
                    className={
                      topupPlan === "overage"
                        ? "button compact primary"
                        : "button compact"
                    }
                    onClick={() => setTopupPlan("overage")}
                  >
                    Overage ($0.03 / GB)
                  </button>
                </div>
                {topupPlan === "overage" ? (
                  <div className="dash-form">
                    <label htmlFor="topup-gb-input">Overage gigabytes</label>
                    <input
                      id="topup-gb-input"
                      type="number"
                      min={1}
                      max={10000}
                      step={1}
                      value={topupGigabytes}
                      onChange={(e) => setTopupGigabytes(e.target.value)}
                    />
                  </div>
                ) : null}
                <div className="actions">
                  <button
                    type="button"
                    className="button primary"
                    disabled={toppingUp || !walletAvailable}
                    onClick={() => void onTopup("wallet")}
                  >
                    {toppingUp
                      ? "Processing x402 payment…"
                      : "Pay with browser wallet"}
                  </button>
                  {session.billing?.devSignerEnabled ? (
                    <button
                      type="button"
                      className="button"
                      disabled={toppingUp}
                      onClick={() => void onTopup("dev")}
                    >
                      {toppingUp
                        ? "Signing…"
                        : "Top up with local dev signer"}
                    </button>
                  ) : null}
                </div>
                {topupError ? (
                  <p className="row-status" role="alert">
                    {topupError}
                  </p>
                ) : null}
                {topupStatus ? (
                  <p className="row-status" role="status">
                    {topupStatus}
                    {topupTx ? (
                      <>
                        {" "}
                        <code>{topupTx}</code>
                      </>
                    ) : null}
                  </p>
                ) : null}
              </section>
            ) : null}

            <section
              className="surface-card"
              aria-labelledby="api-secret-heading"
            >
              <div className="card-head">
                <h2 id="api-secret-heading">API secret</h2>
                <span
                  className="status-chip"
                  data-tone={session.embedder.hasSecret ? "ok" : "muted"}
                >
                  {session.embedder.hasSecret ? "Configured" : "Not generated yet"}
                </span>
              </div>
              <dl className="dash-fields">
                <dt>Status</dt>
                <dd>
                  {session.embedder.hasSecret ? (
                    <>
                      Configured:{" "}
                      <code>
                        {session.embedder.secretPrefix
                          ? `${session.embedder.secretPrefix}…`
                          : "whk_…"}
                      </code>
                    </>
                  ) : (
                    "Not generated yet"
                  )}
                </dd>
              </dl>
              <p className="aside">
                {session.embedder.hasSecret
                  ? "Use this Bearer secret from your backend to call POST /v1/users and POST /v1/sessions. Rotating replaces your previous secret immediately."
                  : "Generate a server-side Bearer secret to create end users via POST /v1/users and mint browse sessions via POST /v1/sessions."}
              </p>
              <div className="actions">
                <button
                  type="button"
                  className="button primary"
                  disabled={rotatingSecret}
                  onClick={() => {
                    if (
                      session.embedder.hasSecret &&
                      !window.confirm("Rotate your API secret now? The previous secret stops working immediately.")
                    ) {
                      return;
                    }
                    void onRotateSecret();
                  }}
                >
                  {rotatingSecret
                    ? session.embedder.hasSecret
                      ? "Rotating secret…"
                      : "Generating secret…"
                    : session.embedder.hasSecret
                      ? "Rotate API secret"
                      : "Generate API secret"}
                </button>
              </div>
              {secretError ? (
                <p className="row-status" role="alert">
                  {secretError}
                </p>
              ) : null}

              {revealedSecret ? (
                <div
                  className="secret-reveal-box"
                  role="region"
                  aria-labelledby="revealed-secret-heading"
                >
                  <div className="card-head">
                    <h3 id="revealed-secret-heading">New API secret</h3>
                    <span className="status-chip" data-tone="warn">
                      Shown once
                    </span>
                  </div>
                  <div className="secret-value-row">
                    <code className="secret-value">{revealedSecret}</code>
                    <button
                      type="button"
                      className="button compact"
                      onClick={() => void onCopySecret()}
                    >
                      <CopyIcon />
                      <span>Copy secret</span>
                    </button>
                  </div>
                  <p className="aside">
                    Stored hashed on the Wormhole server. Copy it now; it will not
                    be shown again after you leave or reload this page.
                  </p>
                  {copyStatus ? (
                    <p className="row-status" role="status">
                      {copyStatus}
                    </p>
                  ) : null}
                </div>
              ) : null}

              <div className="code-card dash-code-card">
                <div className="code-card-head">
                  <span className="code-card-label">Quick start · v1 API</span>
                  <button
                    type="button"
                    className="button compact"
                    onClick={() => void onCopySnippet()}
                  >
                    <CopyIcon />
                    <span>Copy snippet</span>
                  </button>
                </div>
                <pre className="code-card-pre">
                  <code>{buildQuickStartSnippet(origin)}</code>
                </pre>
              </div>
              {snippetCopyStatus ? (
                <p className="row-status" role="status">
                  {snippetCopyStatus}
                </p>
              ) : null}
              <div className="actions">
                <button
                  type="button"
                  className="button primary"
                  onClick={() => void onCopyAgentPrompt()}
                >
                  <CopyIcon />
                  <span>Copy AI agent prompt</span>
                </button>
                <Link className="button" href="/docs/agent-prompts">
                  AI agent setup
                </Link>
                <Link className="button" href="/docs/quickstart">
                  Manual setup guide
                </Link>
                <Link className="button" href="/docs/examples">
                  Code examples
                </Link>
              </div>
              {agentPromptStatus ? (
                <p className="row-status" role="status">
                  {agentPromptStatus}
                </p>
              ) : null}
            </section>

            {(() => {
              const configuredDomains =
                session.embedder.customDomains && session.embedder.customDomains.length > 0
                  ? session.embedder.customDomains
                  : session.embedder.customDomain?.host
                    ? [session.embedder.customDomain]
                    : [];
              const verifiedCount = configuredDomains.filter((d) => d.verified).length;
              return (
                <section
                  className="surface-card"
                  id="custom-domain"
                  aria-labelledby="custom-domain-heading"
                >
                  <div className="card-head">
                    <h2 id="custom-domain-heading">Custom domains</h2>
                    <span
                      className="status-chip"
                      data-tone={
                        verifiedCount > 0
                          ? "ok"
                          : configuredDomains.length > 0
                            ? "warn"
                            : "muted"
                      }
                    >
                      {verifiedCount > 0
                        ? `${verifiedCount} verified`
                        : configuredDomains.length > 0
                          ? "Pending verification"
                          : "Default origin"}
                    </span>
                  </div>
                  <p className="aside">
                    Serve the iframe shell and proxied pages on one or more of your
                    own domains with a single <code>WORMHOLE_API_SECRET</code> and
                    zero custom backend code.{" "}
                    <code>&lt;WormholeFrame sessionUrl=&#123;session.iframeUrl&#125; /&gt;</code>{" "}
                    stays unchanged. <code>POST /v1/sessions</code> uses your default
                    verified domain when <code>host</code> is omitted, or pass{" "}
                    <code>&#123;&quot;userId&quot;: &quot;...&quot;, &quot;host&quot;: &quot;browse.mirror2.org&quot;&#125;</code>{" "}
                    to target a specific verified subdomain. Custom domains serve
                    only the iframe shell and proxy routes;{" "}
                    <code>/dashboard</code>, <code>/admin</code>, and OAuth stay on
                    Wormhole’s primary origin.
                  </p>

                  {configuredDomains.length > 0 ? (
                    <div className="stack" aria-label="Configured custom domains">
                      {configuredDomains.map((dom) => {
                        const isVerifying = verifyingDomainHost === dom.host;
                        const isMutating = mutatingDomainHost === dom.host;
                        return (
                          <div
                            key={dom.host}
                            className="secret-reveal-box"
                            role="region"
                            aria-label={`Custom domain ${dom.host}`}
                          >
                            <div className="card-head">
                              <h3>
                                <code>{dom.host}</code>
                              </h3>
                              <div className="row-actions">
                                {dom.isDefault ? (
                                  <span className="status-chip" data-tone="on">
                                    Default
                                  </span>
                                ) : null}
                                <span
                                  className="status-chip"
                                  data-tone={dom.verified ? "ok" : "warn"}
                                >
                                  {dom.verified ? "Verified" : "Pending verification"}
                                </span>
                              </div>
                            </div>
                            <dl className="dash-fields">
                              <dt>Mode</dt>
                              <dd>
                                {dom.mode === "path_rewrite"
                                  ? "Same-domain path rewrite"
                                  : "Dedicated subdomain (CNAME)"}
                              </dd>
                              <dt>Public proxy base</dt>
                              <dd>
                                <code>{dom.publicBase}</code>
                              </dd>
                              <dt>Encoded targets</dt>
                              <dd>
                                {dom.encodeTargets
                                  ? "Enabled (/p/<token>/e/<base64url>)"
                                  : "Cleartext (/p/<token>/<url>)"}
                              </dd>
                              {!dom.verified ? (
                                <>
                                  <dt>Option 1 · DNS TXT</dt>
                                  <dd>
                                    Host: <code>{dom.txtRecordName}</code>
                                    <br />
                                    Value: <code>{dom.txtRecordValue}</code>
                                  </dd>
                                  <dt>Option 2 · HTTP file</dt>
                                  <dd>
                                    Serve <code>{dom.txtRecordValue}</code> at{" "}
                                    <code>{dom.challengeUrl}</code>
                                  </dd>
                                </>
                              ) : null}
                            </dl>
                            <div className="actions">
                              {!dom.verified ? (
                                <>
                                  <button
                                    type="button"
                                    className="button compact primary"
                                    disabled={isVerifying || isMutating}
                                    onClick={() =>
                                      void onVerifyCustomDomain(dom.host, "auto")
                                    }
                                  >
                                    {isVerifying ? "Verifying…" : "Verify now"}
                                  </button>
                                  <button
                                    type="button"
                                    className="button compact"
                                    disabled={isVerifying || isMutating}
                                    onClick={() =>
                                      void onVerifyCustomDomain(dom.host, "dns")
                                    }
                                  >
                                    Check DNS TXT
                                  </button>
                                  <button
                                    type="button"
                                    className="button compact"
                                    disabled={isVerifying || isMutating}
                                    onClick={() =>
                                      void onVerifyCustomDomain(dom.host, "http")
                                    }
                                  >
                                    Check HTTP challenge
                                  </button>
                                </>
                              ) : null}
                              {dom.verified && !dom.isDefault ? (
                                <button
                                  type="button"
                                  className="button compact"
                                  disabled={isVerifying || isMutating}
                                  onClick={() =>
                                    void onSetDefaultCustomDomain(dom.host)
                                  }
                                >
                                  {isMutating ? "Updating…" : "Set default"}
                                </button>
                              ) : null}
                              <button
                                type="button"
                                className="button compact"
                                disabled={isVerifying || isMutating}
                                onClick={() => {
                                  if (!window.confirm(`Remove custom domain ${dom.host}?`)) return;
                                  void onRemoveCustomDomain(dom.host);
                                }}
                              >
                                {isMutating ? "Removing…" : "Remove"}
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : null}

                  <div className="domain-mode-tabs" role="group" aria-label="Custom domain mode">
                    <button
                      type="button"
                      aria-pressed={domainMode === "subdomain"}
                      className={
                        domainMode === "subdomain"
                          ? "button compact primary"
                          : "button compact"
                      }
                      onClick={() => onSelectDomainMode("subdomain")}
                    >
                      Dedicated subdomain (CNAME)
                    </button>
                    <button
                      type="button"
                      aria-pressed={domainMode === "path_rewrite"}
                      className={
                        domainMode === "path_rewrite"
                          ? "button compact primary"
                          : "button compact"
                      }
                      onClick={() => onSelectDomainMode("path_rewrite")}
                    >
                      Same-domain path rewrite
                    </button>
                  </div>

                  {domainMode === "path_rewrite" ? (
                    <div className="domain-warning-box" role="note">
                      <strong>Trade-offs for same-domain path rewrites</strong>
                      <span>
                        Proxied documents share your site’s origin, exposing
                        non-<code>HttpOnly</code> cookies, <code>localStorage</code>,
                        and same-origin APIs on your domain to scripts in proxied
                        pages unless isolated via iframe sandboxing. Incoming{" "}
                        <code>Cookie</code> and <code>Authorization</code> headers
                        are still stripped by Wormhole before every upstream fetch.
                      </span>
                      <span>
                        Traffic is also subject to your host’s reverse-proxy rewrite
                        timeouts, payload limits, egress billing, and lack of
                        WebSocket/v2 tunnel proxying. Pure static hosts without
                        reverse-proxy rewrites (such as GitHub Pages) cannot use
                        path rewrites; use a dedicated subdomain instead.
                      </span>
                    </div>
                  ) : (
                    <p className="aside">
                      Point one or more neutral subdomains (such as{" "}
                      <code>browse.mirror1.com</code>,{" "}
                      <code>browse.mirror2.org</code>) at Wormhole with{" "}
                      <code>CNAME</code> records (up to 25 domains per account;
                      unlimited for admins). Works with pure static hosts
                      (including GitHub Pages), keeps proxied documents off your
                      main origin (keep your own site cookies host-only), and
                      supports WebSockets, v2 tunnels, and Hybrid Remote Chromium.
                      Self-hosted deploys can pair this with Caddy on-demand TLS via{" "}
                      <code>GET /internal/tls-check</code>.
                    </p>
                  )}

                  <form
                    className="dash-form"
                    onSubmit={(e) => void onSaveCustomDomain(e)}
                  >
                    <label htmlFor="custom-domain-host-input">
                      {domainMode === "path_rewrite"
                        ? "Your site hostname (or base URL)"
                        : "Dedicated subdomain hostname"}
                    </label>
                    <input
                      id="custom-domain-host-input"
                      name="host"
                      type="text"
                      required
                      autoComplete="off"
                      spellCheck={false}
                      value={domainHost}
                      onChange={(e) => setDomainHost(e.target.value)}
                      placeholder={
                        domainMode === "path_rewrite"
                          ? "embedder.com"
                          : "browse.embedder.com"
                      }
                    />

                    <label htmlFor="custom-domain-prefix-input">
                      {domainMode === "path_rewrite"
                        ? "Neutral path prefix (required; avoid /proxy)"
                        : "Optional neutral path prefix (leave blank for subdomain root)"}
                    </label>
                    <input
                      id="custom-domain-prefix-input"
                      name="prefix"
                      type="text"
                      required={domainMode === "path_rewrite"}
                      autoComplete="off"
                      spellCheck={false}
                      value={domainPrefix}
                      onChange={(e) => setDomainPrefix(e.target.value)}
                      placeholder={domainMode === "path_rewrite" ? "/portal" : ""}
                    />

                    <label className="dash-checkbox">
                      <input
                        type="checkbox"
                        checked={domainEncodeTargets}
                        onChange={(e) => setDomainEncodeTargets(e.target.checked)}
                      />
                      <span>
                        Encode target URLs in path segments (
                        <code>/p/&lt;token&gt;/e/&lt;base64url&gt;</code>: hides
                        cleartext target hostnames in URLs)
                      </span>
                    </label>

                    <div className="actions">
                      <button
                        type="submit"
                        className="button primary"
                        disabled={savingDomain}
                      >
                        {savingDomain ? "Adding…" : "Add custom domain"}
                      </button>
                      {configuredDomains.length > 0 ? (
                        <button
                          type="button"
                          className="button"
                          disabled={savingDomain}
                          onClick={() => {
                            if (!window.confirm("Clear all configured custom domains?")) return;
                            void onClearCustomDomain();
                          }}
                        >
                          Clear all domains
                        </button>
                      ) : null}
                    </div>
                  </form>

                  {domainMode === "path_rewrite" ? (
                    <div className="code-card dash-code-card">
                      <div className="code-card-head">
                        <span className="code-card-label">
                          Declarative host rewrite config
                        </span>
                      </div>
                      <pre className="code-card-pre">
                        <code>{buildPathRewriteSnippet(origin, domainPrefix)}</code>
                      </pre>
                    </div>
                  ) : null}

                  {domainError ? (
                    <p className="row-status" role="alert">
                      {domainError}
                    </p>
                  ) : null}
                  {domainStatus ? (
                    <p className="row-status" role="status">
                      {domainStatus}
                    </p>
                  ) : null}
                </section>
              );
            })()}

            <section
              className="surface-card"
              id="own-users"
              aria-labelledby="own-users-heading"
            >
              <div className="card-head">
                <h2 id="own-users-heading">End users</h2>
                <span className="status-chip nums" data-tone="muted">
                  {(session.ownUsers ?? []).length}{" "}
                  {(session.ownUsers ?? []).length === 1 ? "user" : "users"}
                </span>
              </div>
              {(session.ownUsers ?? []).length === 0 ? (
                <p className="aside">
                  No end users yet. Call <code>POST /v1/users</code> with your API
                  secret to create an end user and set their starting byte budget.
                </p>
              ) : (
                <div
                  className="table-wrap"
                  role="region"
                  tabIndex={0}
                  aria-labelledby="own-users-caption"
                >
                  <table>
                    <caption id="own-users-caption">
                      End users created under your embedder account
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">User</th>
                        <th scope="col" className="align-end">
                          Consumed
                        </th>
                        <th scope="col" className="align-end">
                          Remaining bytes
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {(session.ownUsers ?? []).map((user) => (
                        <tr key={user.id}>
                          <th scope="row">
                            <code>{user.id}</code>
                          </th>
                          <td className="nums align-end">
                            {numberFormat.format(user.consumed)} B
                          </td>
                          <td className="nums align-end">
                            {numberFormat.format(user.remaining)} B
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section
              className="surface-card"
              aria-labelledby="free-tier-demo-heading"
            >
              <div className="card-head">
                <h2 id="free-tier-demo-heading">
                  {session.embedder.admin
                    ? "Browser Demo"
                    : "Free-Tier Browser Demo"}
                </h2>
                <span className="status-chip" data-tone="on">
                  {session.embedder.admin ? "Admin · No limits" : "Free Tier"}
                </span>
              </div>
              <p className="aside">
                {session.embedder.admin
                  ? "Browse with DuckDuckGo (default) or Google search, unlimited tabs, a unified search & address bar, and the v2 encrypted tunnel with browser-side HTML/CSS/JS rewriting. Saved admin accounts have no usage limits."
                  : "Open Wormhole’s metered multi-tab browser with DuckDuckGo (default) or Google search, up to 3 concurrent tabs, a unified search & address bar, and the v2 encrypted tunnel with browser-side HTML/CSS/JS rewriting under strict free-tier caps (5 MiB and 60 requests per 24h, 15 req/min, GET/HEAD only)."}
              </p>
              <div className="actions">
                <Link className="button primary" href="/demo">
                  {session.embedder.admin
                    ? "Open Browser Demo"
                    : "Open Free-Tier Browser"}
                </Link>
              </div>
            </section>
          </>
        ) : (
          <>
            <section
              className="surface-card restricted-card"
              aria-labelledby="sign-in-heading"
              aria-live="polite"
            >
              <div className="card-head">
                <h2 id="sign-in-heading">Sign in</h2>
                <span
                  className="status-chip"
                  data-tone={
                    loading
                      ? "muted"
                      : session?.googleConfigured === false
                        ? "warn"
                        : "on"
                  }
                >
                  {loading
                    ? "Checking session…"
                    : session?.googleConfigured === false
                      ? "OAuth not configured"
                      : "Google OAuth"}
                </span>
              </div>
              <p className="aside">
                {session?.googleConfigured === false
                  ? "Google OAuth is not configured on this Wormhole server yet."
                  : "Sign in with Google to view your embedder identity, rotate your server-side API secret, and manage your Wormhole account directly on this domain."}
              </p>
              <div className="card-actions">
                <GoogleSignIn
                  origin={origin}
                  nextPath="/dashboard"
                  disabled={session?.googleConfigured === false}
                />
              </div>
            </section>

            <section
              className="surface-card"
              aria-labelledby="dashboard-overview-heading"
            >
              <div className="card-head">
                <h2 id="dashboard-overview-heading">
                  How embedder integration works
                </h2>
                <span className="status-chip" data-tone="muted">
                  v{VERSION} API
                </span>
              </div>
              <p className="aside">
                Wormhole separates operator management from visitor browsing.
                Your backend authenticates to <code>{origin}</code> with a
                hashed Bearer secret (<code>whk_…</code>), creates metered end
                users, and mints short-lived 256-bit browse tokens for{" "}
                <code>&lt;WormholeFrame&gt;</code>. Visitors never hold your API
                secret or receive a Wormhole password.
              </p>
              <div className="demo-gate-columns">
                <div className="demo-gate-box">
                  <h3>What you manage here</h3>
                  <ul className="demo-feature-list">
                    <li>
                      Generate or rotate a 192-bit server-side API secret stored
                      SHA-256 hashed on the C++20 ledger
                    </li>
                    <li>
                      Inspect end users created via <code>POST /v1/users</code>,
                      including consumed and remaining byte budgets
                    </li>
                    <li>
                      Start your once-per-account Operator Trial (10 min / 40 MB)
                      or top up bandwidth via x402 (<code>$12 / 200 GB</code>,{" "}
                      <code>$0.03 / GB</code> overage)
                    </li>
                    <li>
                      Launch the account-gated Free-Tier Browser Demo at{" "}
                      <Link href="/demo">/demo</Link> with DuckDuckGo and Google
                      search
                    </li>
                  </ul>
                </div>
                <div className="demo-gate-box">
                  <h3>Server-side v1 workflow</h3>
                  <div className="code-card">
                    <div className="code-card-head">
                      <span className="code-card-label">Quick start · v1 API</span>
                    </div>
                    <pre className="code-card-pre">
                      <code>{buildQuickStartSnippet(origin)}</code>
                    </pre>
                  </div>
                </div>
              </div>
              <div className="actions">
                <Link className="button primary" href="/docs/agent-prompts">
                  AI agent setup
                </Link>
                <Link className="button" href="/docs/quickstart">
                  Manual setup guide
                </Link>
                <Link className="button" href="/docs/api">
                  HTTP API reference
                </Link>
                <a className="button" href="/openapi.json">
                  OpenAPI spec
                </a>
                <Link className="button" href="/demo">
                  Open demo
                </Link>
              </div>
            </section>
          </>
        )}
      </article>
    </div>
  );
}
