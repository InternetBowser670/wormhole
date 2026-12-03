"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { GoogleSignIn } from "@/components/google-sign-in";
import { RefreshIcon } from "@/components/icons";
import {
  authErrorMessage,
  fetchDashboardSession,
  postDashboardAction,
  type DashboardSessionPayload,
} from "@/lib/dashboard";

const numberFormat = new Intl.NumberFormat("en-US");

export function EmbedderDashboard({ origin }: { origin: string }) {
  const [session, setSession] = useState<DashboardSessionPayload | null>(null);
  const [loading, setLoading] = useState(Boolean(origin));
  const [refreshing, setRefreshing] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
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
    setSession(result.session);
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
        ) : loading ? (
          <section className="surface-card restricted-card" aria-live="polite">
            <div className="card-head">
              <h2>Account session</h2>
              <span className="status-chip" data-tone="muted">
                Checking session…
              </span>
            </div>
            <p className="aside">
              Contacting <code>{origin}</code> to check your dashboard session.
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
          <section
            className="surface-card restricted-card"
            aria-labelledby="sign-in-heading"
          >
            <div className="card-head">
              <h2 id="sign-in-heading">Sign in</h2>
              <span
                className="status-chip"
                data-tone={session?.googleConfigured === false ? "warn" : "on"}
              >
                {session?.googleConfigured === false
                  ? "OAuth not configured"
                  : "Google OAuth"}
              </span>
            </div>
            <p className="aside">
              {session?.googleConfigured === false
                ? "Google OAuth is not configured on this Wormhole server yet."
                : "Sign in with Google to view your embedder identity and manage your Wormhole account directly on this domain."}
            </p>
            <div className="card-actions">
              <GoogleSignIn
                origin={origin}
                nextPath="/dashboard"
                disabled={session?.googleConfigured === false}
              />
            </div>
          </section>
        )}
      </article>
    </div>
  );
}
