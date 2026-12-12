"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { AdminDirectory } from "@/components/admin-directory";
import { FeedbackTriage } from "@/components/feedback-triage";
import { GoogleSignIn } from "@/components/google-sign-in";
import { RefreshIcon } from "@/components/icons";
import { LedgerForm } from "@/components/ledger-form";
import {
  fetchDashboardSession,
  fixtureAdmins,
  fixtureEmbedders,
  fixtureUsers,
  postDashboardAction,
  type DashboardSessionPayload,
  type FixtureEmbedder,
} from "@/lib/dashboard";

const unlimitedMessage =
  "Unlimited embed is saved on the Wormhole server. This preview does not write the ledger.";
const adminMessage =
  "Admin access is saved on the Wormhole server. This preview does not write the ledger.";
const bytesMessage =
  "Remaining bytes are saved on the Wormhole server. This preview does not write the ledger.";
const balanceMessage =
  "Embedder balances are saved on the Wormhole server. This preview does not write the ledger.";

const numberFormat = new Intl.NumberFormat("en-US");

function onOff(value: boolean) {
  return value ? "On" : "Off";
}

function FixtureRowButton({
  id,
  rowId,
  name,
  value,
  muted,
  children,
}: {
  id: string;
  rowId: string;
  name: string;
  value: string;
  muted?: boolean;
  children: string;
}) {
  return (
    <button
      className={muted ? "button compact subtle" : "button compact"}
      id={id}
      type="submit"
      name={name}
      value={value}
      aria-labelledby={`${id} ${rowId}`}
    >
      {children}
    </button>
  );
}

function FixtureEmbedderRow({ row, index }: { row: FixtureEmbedder; index: number }) {
  const rowId = `embedder-row-${index}`;
  const balanceInputId = `embedder-balance-${index}`;
  const balanceLabelId = `embedder-balance-label-${index}`;
  return (
    <tr>
      <th id={rowId} scope="row">
        {row.name}
      </th>
      <td>{row.email}</td>
      <td>
        <code>{row.subject}</code>
      </td>
      <td>
        {row.hasSecret ? (
          row.secretPrefix ? (
            <code>{row.secretPrefix}…</code>
          ) : (
            <span className="status-chip" data-tone="ok">
              Configured
            </span>
          )
        ) : (
          <span className="status-chip" data-tone="muted">
            None
          </span>
        )}
      </td>
      <td>
        <div className="cell-stack">
          <span className="status-chip" data-tone={row.admin ? "on" : "muted"}>
            {onOff(row.admin)}
          </span>
          <LedgerForm className="cell-form" labelledBy={rowId} message={adminMessage}>
            <input type="hidden" name="subject" value={row.subject} />
            <div className="row-actions">
              <FixtureRowButton
                id={`grant-admin-${index}`}
                rowId={rowId}
                name="admin"
                value="1"
                muted={row.admin}
              >
                Grant admin
              </FixtureRowButton>
              <FixtureRowButton
                id={`revoke-admin-${index}`}
                rowId={rowId}
                name="admin"
                value="0"
                muted={!row.admin}
              >
                Revoke admin
              </FixtureRowButton>
            </div>
          </LedgerForm>
        </div>
      </td>
      <td>
        <span className="status-chip" data-tone={row.unlimited ? "on" : "muted"}>
          {onOff(row.unlimited)}
        </span>
      </td>
      <td>
        <LedgerForm
          className="cell-form inline-bytes"
          labelledBy={rowId}
          message={balanceMessage}
        >
          <label
            id={balanceLabelId}
            htmlFor={balanceInputId}
            className="sr-only-desktop"
          >
            Balance (bytes)
          </label>
          <div className="inline-input-row">
            <input
              id={balanceInputId}
              name="balance"
              type="number"
              min={0}
              step={1}
              inputMode="numeric"
              required
              defaultValue={row.balance}
              aria-labelledby={`${balanceLabelId} ${rowId}`}
            />
            <input type="hidden" name="subject" value={row.subject} />
            <button
              className="button compact"
              id={`save-balance-${index}`}
              type="submit"
              aria-labelledby={`save-balance-${index} ${rowId}`}
            >
              Save
            </button>
          </div>
        </LedgerForm>
      </td>
      <td>
        <LedgerForm className="cell-form" labelledBy={rowId} message={unlimitedMessage}>
          <input type="hidden" name="subject" value={row.subject} />
          <div className="row-actions">
            <FixtureRowButton
              id={`grant-unlimited-${index}`}
              rowId={rowId}
              name="unlimited"
              value="1"
              muted={row.unlimited}
            >
              Grant unlimited access
            </FixtureRowButton>
            <FixtureRowButton
              id={`revoke-unlimited-${index}`}
              rowId={rowId}
              name="unlimited"
              value="0"
              muted={!row.unlimited}
            >
              Revoke unlimited access
            </FixtureRowButton>
          </div>
        </LedgerForm>
      </td>
    </tr>
  );
}

function FixtureAdminPreview() {
  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">Dashboard</p>
          <h1>Admin dashboard</h1>
          <p className="lede">
            A saved admin sees the admin list, every saved embedder, and every end
            user.
          </p>
          <p className="aside">
            Showing fixture preview rows because <code>WORMHOLE_ADMIN_PREVIEW=1</code>{" "}
            is set and no live admin session is active. Sign in on the{" "}
            <Link href="/dashboard">embedder dashboard</Link> to manage the live
            SQLite ledger.
          </p>
        </header>

        <hr className="section-rule" />

        <div className="dash-grid">
          <section className="surface-card" aria-labelledby="unlimited-heading">
            <LedgerForm
              id="unlimited-grant"
              className="dash-form"
              labelledBy="unlimited-heading"
              message={unlimitedMessage}
              statusId="grant-status"
            >
              <div className="card-head">
                <h2 id="unlimited-heading">Unlimited embed</h2>
                <span className="status-chip" data-tone="muted">
                  Fixture
                </span>
              </div>
              <label htmlFor="embedder-subject-input">Embedder subject</label>
              <input
                id="embedder-subject-input"
                name="subject"
                type="text"
                placeholder="e.g. fixture-operator"
                required
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
              />
              <div className="row-actions">
                <button
                  className="button primary compact"
                  id="grant-unlimited-subject"
                  type="submit"
                  name="unlimited"
                  value="1"
                  aria-labelledby="grant-unlimited-subject unlimited-heading"
                >
                  Grant unlimited access
                </button>
                <button
                  className="button compact"
                  id="revoke-unlimited-subject"
                  type="submit"
                  name="unlimited"
                  value="0"
                  aria-labelledby="revoke-unlimited-subject unlimited-heading"
                >
                  Revoke unlimited access
                </button>
              </div>
            </LedgerForm>
          </section>

          <section
            className="surface-card"
            id="admin-list"
            aria-labelledby="admin-list-heading"
          >
            <div className="card-head">
              <h2 id="admin-list-heading">Admins</h2>
              <span className="status-chip nums" data-tone="muted">
                {fixtureAdmins.length} listed
              </span>
            </div>
            <p className="aside">
              Rows stored in the SQLite <code>admins</code> table by email or Google
              subject.
            </p>
            <ul className="admin-list">
              {fixtureAdmins.map((entry) => (
                <li key={entry}>
                  <code>{entry}</code>
                </li>
              ))}
            </ul>
          </section>
        </div>

        <section
          className="section"
          id="account-directory"
          aria-labelledby="embedder-directory-heading"
        >
          <div className="section-head">
            <h2 id="embedder-directory-heading">Embedder accounts</h2>
            <span className="status-chip nums" data-tone="muted">
              {fixtureEmbedders.length} accounts
            </span>
          </div>
          <div
            className="table-wrap"
            role="region"
            tabIndex={0}
            aria-labelledby="embedder-directory-caption"
          >
            <table>
              <caption id="embedder-directory-caption">
                Fixture embedder accounts
              </caption>
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Email</th>
                  <th scope="col">Subject</th>
                  <th scope="col">API secret</th>
                  <th scope="col">Admin</th>
                  <th scope="col">Unlimited</th>
                  <th scope="col">Balance</th>
                  <th scope="col">Access</th>
                </tr>
              </thead>
              <tbody>
                {fixtureEmbedders.map((row, index) => (
                  <FixtureEmbedderRow key={row.subject} row={row} index={index} />
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section
          className="section"
          id="user-directory"
          aria-labelledby="user-directory-heading"
        >
          <div className="section-head">
            <h2 id="user-directory-heading">End users</h2>
            <span className="status-chip nums" data-tone="muted">
              {fixtureUsers.length} users
            </span>
          </div>
          <div
            className="table-wrap"
            role="region"
            tabIndex={0}
            aria-labelledby="user-directory-caption"
          >
            <table>
              <caption id="user-directory-caption">Fixture end users</caption>
              <thead>
                <tr>
                  <th scope="col">User</th>
                  <th scope="col">Embedder</th>
                  <th scope="col" className="align-end">
                    Consumed
                  </th>
                  <th scope="col">Remaining bytes</th>
                </tr>
              </thead>
              <tbody>
                {fixtureUsers.map((row, index) => {
                  const rowId = `user-row-${index}`;
                  const inputId = `user-remaining-${index}`;
                  const labelId = `user-remaining-label-${index}`;
                  return (
                    <tr key={row.id}>
                      <th id={rowId} scope="row">
                        <code>{row.id}</code>
                      </th>
                      <td>
                        <code>{row.embedderId}</code>
                      </td>
                      <td className="nums align-end">
                        {numberFormat.format(row.consumed)} B
                      </td>
                      <td>
                        <LedgerForm
                          className="cell-form inline-bytes"
                          labelledBy={rowId}
                          message={bytesMessage}
                        >
                          <label
                            id={labelId}
                            htmlFor={inputId}
                            className="sr-only-desktop"
                          >
                            Remaining bytes
                          </label>
                          <div className="inline-input-row">
                            <input
                              id={inputId}
                              name="remaining"
                              type="number"
                              min={0}
                              step={1}
                              inputMode="numeric"
                              required
                              defaultValue={row.remaining}
                              aria-labelledby={`${labelId} ${rowId}`}
                            />
                            <input type="hidden" name="user" value={row.id} />
                            <button
                              className="button compact"
                              id={`save-remaining-${index}`}
                              type="submit"
                              aria-labelledby={`save-remaining-${index} ${rowId}`}
                            >
                              Save remaining bytes
                            </button>
                          </div>
                        </LedgerForm>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      </article>
    </div>
  );
}

export function AdminDashboard({
  origin,
  previewEnabled = false,
}: {
  origin: string;
  previewEnabled?: boolean;
}) {
  const [session, setSession] = useState<DashboardSessionPayload | null>(null);
  const [loading, setLoading] = useState(Boolean(origin));
  const [refreshing, setRefreshing] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [error, setError] = useState("");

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
    if (!origin) return;
    const controller = new AbortController();
    fetchDashboardSession(origin, controller.signal)
      .then((next) => {
        setSession(next);
        setError("");
      })
      .catch((err: unknown) => {
        if (err instanceof Error && err.name === "AbortError") return;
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
    setSession(result.session);
  }

  if (loading) {
    return (
      <div className="container">
        <article className="stack">
          <header className="page-head">
            <p className="eyebrow">Restricted</p>
            <h1>Admin dashboard</h1>
          </header>
          <hr className="section-rule" />
          <section className="surface-card restricted-card" aria-live="polite">
            <div className="card-head">
              <h2>Checking admin access</h2>
              <span className="status-chip" data-tone="muted">
                Checking…
              </span>
            </div>
            <p className="aside">
              Verifying your dashboard session against <code>{origin}</code>.
            </p>
          </section>
        </article>
      </div>
    );
  }

  if (session && session.signedIn && session.embedder.admin) {
    return (
      <div className="container">
        <article className="stack">
          <header className="page-head">
            <p className="eyebrow">Dashboard</p>
            <h1>Admin dashboard</h1>
            <p className="lede">
              Signed in as <strong>{session.embedder.email}</strong>. Changes
              write directly to the Wormhole SQLite ledger.
            </p>
            <div className="actions">
              <button
                type="button"
                className="button"
                disabled={refreshing}
                onClick={() => void onRefresh()}
              >
                <RefreshIcon spinning={refreshing} />
                <span>{refreshing ? "Refreshing…" : "Refresh"}</span>
              </button>
              <Link className="button" href="/dashboard">
                Embedder dashboard
              </Link>
              <Link className="button" href="#feedback-triage">
                Feedback triage
              </Link>
              <button
                type="button"
                className="button"
                disabled={signingOut}
                onClick={() => void onSignOut()}
              >
                {signingOut ? "Signing out…" : "Sign out"}
              </button>
            </div>
          </header>

          <hr className="section-rule" />

          <FeedbackTriage origin={origin} csrf={session.csrf} />

          <AdminDirectory
            origin={origin}
            session={session}
            onSessionUpdate={(next) => setSession(next)}
          />
        </article>
      </div>
    );
  }

  if (previewEnabled) {
    return <FixtureAdminPreview />;
  }

  const signedInNonAdmin = session && session.signedIn && !session.embedder.admin;

  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">Restricted</p>
          <h1>Admin access required</h1>
          <p className="lede">
            Only saved admins listed in the Wormhole server’s SQLite{" "}
            <code>admins</code> table can view the admin directory.
          </p>
        </header>

        <hr className="section-rule" />

        <section
          className="surface-card restricted-card"
          aria-labelledby="restricted-next-heading"
        >
          <div className="card-head">
            <h2 id="restricted-next-heading">
              {signedInNonAdmin
                ? "Your account is not listed as an admin"
                : "Sign in with an admin account"}
            </h2>
            <span className="status-chip" data-tone={error ? "bad" : "muted"}>
              {error
                ? "API unreachable"
                : signedInNonAdmin
                  ? "Not an admin"
                  : "Not signed in"}
            </span>
          </div>
          <p className="aside">
            {error
              ? error
              : signedInNonAdmin
                ? `Signed in as ${session.embedder.email}, which is not listed in the SQLite admins table. Other embedders and visitors do not see the admin list, embedder accounts, or end-user directory.`
                : "Other embedders and visitors do not see the admin list, embedder accounts, or end-user directory. Sign in with Google using an account listed in the SQLite admins table."}
          </p>
          <div className="actions">
            {signedInNonAdmin ? (
              <Link className="button primary" href="/dashboard">
                Go to embedder dashboard
              </Link>
            ) : (
              <GoogleSignIn origin={origin} nextPath="/admin" />
            )}
            <Link className="button" href="/">
              Back to home
            </Link>
          </div>
        </section>
      </article>
    </div>
  );
}
