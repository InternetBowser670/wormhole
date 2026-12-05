"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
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

const numberFormat = new Intl.NumberFormat("en-US");

function buildAgentSetupPrompt(origin: string) {
  const cleanOrigin = origin.replace(/\/$/, "");
  return `Integrate Wormhole v1 (${VERSION}) into this repository.

If you have web access, read the complete docs first: https://wormhole.internetbowser.com/llms-full.txt
Follow the exact Wormhole v1 contract strictly:
- API origin env var: WORMHOLE_API_ORIGIN (default ${cleanOrigin}, strip trailing slash).
- API secret env var: WORMHOLE_API_SECRET (format whk_...). SERVER-ONLY — never expose in client bundles, NEXT_PUBLIC_* / VITE_*, static HTML, or git.
- Create end user: POST <origin>/v1/users with Authorization: Bearer <secret> and JSON {"remainingBytes": 10485760} -> HTTP 201 {"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}.
- Mint browse session: POST <origin>/v1/sessions with Authorization: Bearer <secret> and JSON {"userId":"usr_...","ttlSeconds":3600} -> HTTP 201 {"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"<origin>/frame/?token=<token>"}.
- Do NOT implement billing (POST /v1/topup is unmounted in v1 and returns 404). v1 rewrites HTML and CSS on the server (no JS rewriting or WebSockets yet).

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
  const [error, setError] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);

  async function onRefresh() {
    if (!origin) return;
    setRefreshing(true);
    try {
      const next = await fetchDashboardSession(origin);
      setSession(next);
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
    setSession(result.session);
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

  async function onCopyAgentPrompt() {
    try {
      await navigator.clipboard.writeText(buildAgentSetupPrompt(origin));
      setAgentPromptStatus(
        "Agent prompt copied — paste it into Claude Code, Codex, Cursor, Windsurf, or Antigravity.",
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
            Visitors are not accounts and do not get a password. Payment is not
            in this release. Admin controls are separated on the admin dashboard
            and available only to accounts listed in the SQLite{" "}
            <code>admins</code> table.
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
                <dd id="embedder-email">{session.embedder.email || "—"}</dd>
                <dt>Name</dt>
                <dd id="embedder-name">{session.embedder.name || "—"}</dd>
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
              </dl>
              <div className="actions">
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
                  onClick={() => void onRotateSecret()}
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
                    Stored hashed on the Wormhole server. Copy it now—it will not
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
                  ? "Browse with DuckDuckGo (default) or Google search, unlimited tabs, a unified search & address bar, and the same server-side HTML/CSS rewriting. Saved admin accounts have no usage limits."
                  : "Try Wormhole’s metered multi-tab browser with DuckDuckGo (default) or Google search, up to 3 concurrent tabs, a unified search & address bar, and the same server-side HTML/CSS rewriting under strict free-tier caps (5 MiB and 60 requests per 24h, 15 req/min, GET/HEAD only)."}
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
                      Check your embedder balance and unlimited-embed status
                      while v1 remains free (<code>POST /v1/topup</code>{" "}
                      unmounted)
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
