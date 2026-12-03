"use client";

import { useState, type FormEvent } from "react";
import {
  postDashboardAction,
  type DashboardSessionPayload,
  type EmbedderAccount,
  type SignedInDashboardSession,
} from "@/lib/dashboard";

const numberFormat = new Intl.NumberFormat("en-US");

function onOff(value: boolean) {
  return value ? "On" : "Off";
}

function EmbedderRow({
  origin,
  csrf,
  row,
  index,
  onSessionUpdate,
}: {
  origin: string;
  csrf: string;
  row: EmbedderAccount;
  index: number;
  onSessionUpdate: (next: DashboardSessionPayload) => void;
}) {
  const [adminStatus, setAdminStatus] = useState("");
  const [adminBusy, setAdminBusy] = useState(false);
  const [unlimitedStatus, setUnlimitedStatus] = useState("");
  const [unlimitedBusy, setUnlimitedBusy] = useState(false);
  const [balanceDraft, setBalanceDraft] = useState<string | null>(null);
  const [balanceStatus, setBalanceStatus] = useState("");
  const [balanceBusy, setBalanceBusy] = useState(false);

  const effectiveBalance = balanceDraft ?? String(row.balance);

  const rowId = `embedder-row-${index}`;
  const balanceInputId = `embedder-balance-${index}`;
  const balanceLabelId = `embedder-balance-label-${index}`;

  async function onAdminToggle(value: "0" | "1") {
    setAdminBusy(true);
    setAdminStatus("Saving admin change…");
    const result = await postDashboardAction(origin, "/dashboard/admin", {
      subject: row.subject,
      admin: value,
      csrf,
    });
    setAdminBusy(false);
    if (!result.ok) {
      setAdminStatus(result.error);
      return;
    }
    setAdminStatus(value === "1" ? "Admin granted." : "Admin revoked.");
    onSessionUpdate(result.session);
  }

  async function onUnlimitedToggle(value: "0" | "1") {
    setUnlimitedBusy(true);
    setUnlimitedStatus("Saving unlimited access…");
    const result = await postDashboardAction(origin, "/dashboard/grant", {
      subject: row.subject,
      unlimited: value,
      csrf,
    });
    setUnlimitedBusy(false);
    if (!result.ok) {
      setUnlimitedStatus(result.error);
      return;
    }
    setUnlimitedStatus(value === "1" ? "Unlimited access granted." : "Unlimited access revoked.");
    onSessionUpdate(result.session);
  }

  async function onBalanceSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBalanceBusy(true);
    setBalanceStatus("Saving balance…");
    const result = await postDashboardAction(origin, "/dashboard/balance", {
      subject: row.subject,
      balance: effectiveBalance.trim(),
      csrf,
    });
    setBalanceBusy(false);
    if (!result.ok) {
      setBalanceStatus(result.error);
      return;
    }
    setBalanceDraft(null);
    setBalanceStatus("Balance saved.");
    onSessionUpdate(result.session);
  }

  return (
    <tr>
      <th id={rowId} scope="row">
        {row.name || "—"}
      </th>
      <td>{row.email || "—"}</td>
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
          <div className="cell-form" aria-labelledby={rowId}>
            <div className="row-actions">
              <button
                className={row.admin ? "button compact subtle" : "button compact"}
                id={`grant-admin-${index}`}
                type="button"
                disabled={adminBusy}
                aria-labelledby={`grant-admin-${index} ${rowId}`}
                onClick={() => onAdminToggle("1")}
              >
                Grant admin
              </button>
              <button
                className={!row.admin ? "button compact subtle" : "button compact"}
                id={`revoke-admin-${index}`}
                type="button"
                disabled={adminBusy}
                aria-labelledby={`revoke-admin-${index} ${rowId}`}
                onClick={() => onAdminToggle("0")}
              >
                Revoke admin
              </button>
            </div>
            <p className="row-status" aria-live="polite">
              {adminStatus}
            </p>
          </div>
        </div>
      </td>
      <td>
        <span className="status-chip" data-tone={row.unlimited ? "on" : "muted"}>
          {onOff(row.unlimited)}
        </span>
      </td>
      <td>
        <form
          className="cell-form inline-bytes"
          aria-labelledby={rowId}
          onSubmit={onBalanceSubmit}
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
              value={effectiveBalance}
              onChange={(event) => setBalanceDraft(event.target.value)}
              aria-labelledby={`${balanceLabelId} ${rowId}`}
            />
            <button
              className="button compact"
              id={`save-balance-${index}`}
              type="submit"
              disabled={balanceBusy}
              aria-labelledby={`save-balance-${index} ${rowId}`}
            >
              Save
            </button>
          </div>
          <p className="row-status" aria-live="polite">
            {balanceStatus}
          </p>
        </form>
      </td>
      <td>
        <div className="cell-form" aria-labelledby={rowId}>
          <div className="row-actions">
            <button
              className={row.unlimited ? "button compact subtle" : "button compact"}
              id={`grant-unlimited-${index}`}
              type="button"
              disabled={unlimitedBusy}
              aria-labelledby={`grant-unlimited-${index} ${rowId}`}
              onClick={() => onUnlimitedToggle("1")}
            >
              Grant unlimited access
            </button>
            <button
              className={!row.unlimited ? "button compact subtle" : "button compact"}
              id={`revoke-unlimited-${index}`}
              type="button"
              disabled={unlimitedBusy}
              aria-labelledby={`revoke-unlimited-${index} ${rowId}`}
              onClick={() => onUnlimitedToggle("0")}
            >
              Revoke unlimited access
            </button>
          </div>
          <p className="row-status" aria-live="polite">
            {unlimitedStatus}
          </p>
        </div>
      </td>
    </tr>
  );
}

function UserRow({
  origin,
  csrf,
  id,
  embedderId,
  consumed,
  remaining,
  index,
  onSessionUpdate,
}: {
  origin: string;
  csrf: string;
  id: string;
  embedderId: string;
  consumed: number;
  remaining: number;
  index: number;
  onSessionUpdate: (next: DashboardSessionPayload) => void;
}) {
  const [draft, setDraft] = useState(String(remaining));
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const rowId = `user-row-${index}`;
  const inputId = `user-remaining-${index}`;
  const labelId = `user-remaining-label-${index}`;

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setStatus("Saving remaining bytes…");
    const result = await postDashboardAction(origin, "/dashboard/users", {
      user: id,
      remaining: draft.trim(),
      csrf,
    });
    setBusy(false);
    if (!result.ok) {
      setStatus(result.error);
      return;
    }
    setStatus("Remaining bytes saved.");
    onSessionUpdate(result.session);
  }

  return (
    <tr>
      <th id={rowId} scope="row">
        <code>{id}</code>
      </th>
      <td>
        <code>{embedderId}</code>
      </td>
      <td className="nums align-end">{numberFormat.format(consumed)} B</td>
      <td>
        <form
          className="cell-form inline-bytes"
          aria-labelledby={rowId}
          onSubmit={onSubmit}
        >
          <label id={labelId} htmlFor={inputId} className="sr-only-desktop">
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
              value={draft}
              onChange={(event) => setDraft(event.target.value)}
              aria-labelledby={`${labelId} ${rowId}`}
            />
            <button
              className="button compact"
              id={`save-remaining-${index}`}
              type="submit"
              disabled={busy}
              aria-labelledby={`save-remaining-${index} ${rowId}`}
            >
              Save remaining bytes
            </button>
          </div>
          <p className="row-status" aria-live="polite">
            {status}
          </p>
        </form>
      </td>
    </tr>
  );
}

export function AdminDirectory({
  origin,
  session,
  onSessionUpdate,
}: {
  origin: string;
  session: SignedInDashboardSession;
  onSessionUpdate: (next: DashboardSessionPayload) => void;
}) {
  const [subjectInput, setSubjectInput] = useState("");
  const [grantBusy, setGrantBusy] = useState(false);
  const [grantStatus, setGrantStatus] = useState("");

  const admins = session.admins ?? [];
  const embedders = session.embedders ?? [];
  const users = session.users ?? [];

  async function submitSubjectGrant(value: "0" | "1") {
    const trimmed = subjectInput.trim();
    if (!trimmed) {
      setGrantStatus("Enter an embedder subject first.");
      return;
    }
    setGrantBusy(true);
    setGrantStatus("Saving unlimited access…");
    const result = await postDashboardAction(origin, "/dashboard/grant", {
      subject: trimmed,
      unlimited: value,
      csrf: session.csrf,
    });
    setGrantBusy(false);
    if (!result.ok) {
      setGrantStatus(result.error);
      return;
    }
    setGrantStatus(
      value === "1"
        ? `Unlimited access granted for ${trimmed}.`
        : `Unlimited access revoked for ${trimmed}.`,
    );
    onSessionUpdate(result.session);
  }

  return (
    <>
      <div className="dash-grid">
        <section className="surface-card" aria-labelledby="unlimited-heading">
          <form
            id="unlimited-grant"
            className="dash-form"
            aria-labelledby="unlimited-heading"
            onSubmit={(event) => {
              event.preventDefault();
              void submitSubjectGrant("1");
            }}
          >
            <div className="card-head">
              <h2 id="unlimited-heading">Unlimited embed</h2>
              <span className="status-chip" data-tone="on">
                Live ledger
              </span>
            </div>
            <label htmlFor="embedder-subject-input">Embedder subject</label>
            <input
              id="embedder-subject-input"
              name="subject"
              type="text"
              placeholder="Google subject or embedder id"
              required
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={subjectInput}
              onChange={(event) => setSubjectInput(event.target.value)}
            />
            <div className="row-actions">
              <button
                className="button primary compact"
                id="grant-unlimited-subject"
                type="submit"
                disabled={grantBusy}
                aria-labelledby="grant-unlimited-subject unlimited-heading"
              >
                Grant unlimited access
              </button>
              <button
                className="button compact"
                id="revoke-unlimited-subject"
                type="button"
                disabled={grantBusy}
                aria-labelledby="revoke-unlimited-subject unlimited-heading"
                onClick={() => void submitSubjectGrant("0")}
              >
                Revoke unlimited access
              </button>
            </div>
            <p className="row-status" id="grant-status" aria-live="polite">
              {grantStatus}
            </p>
          </form>
        </section>

        <section
          className="surface-card"
          id="admin-list"
          aria-labelledby="admin-list-heading"
        >
          <div className="card-head">
            <h2 id="admin-list-heading">Admins</h2>
            <span className="status-chip nums" data-tone="muted">
              {admins.length} listed
            </span>
          </div>
          <p className="aside">
            Rows stored in the SQLite <code>admins</code> table by email or Google
            subject.
          </p>
          {admins.length === 0 ? (
            <p className="aside">No admins are stored yet.</p>
          ) : (
            <ul className="admin-list">
              {admins.map((entry) => (
                <li key={entry}>
                  <code>{entry}</code>
                </li>
              ))}
            </ul>
          )}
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
            {embedders.length} accounts
          </span>
        </div>
        {embedders.length === 0 ? (
          <p className="aside">No embedder accounts are stored yet.</p>
        ) : (
          <div
            className="table-wrap"
            role="region"
            tabIndex={0}
            aria-labelledby="embedder-directory-caption"
          >
            <table>
              <caption id="embedder-directory-caption">
                Saved embedder accounts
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
                {embedders.map((row, index) => (
                  <EmbedderRow
                    key={row.subject}
                    origin={origin}
                    csrf={session.csrf}
                    row={row}
                    index={index}
                    onSessionUpdate={onSessionUpdate}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section
        className="section"
        id="user-directory"
        aria-labelledby="user-directory-heading"
      >
        <div className="section-head">
          <h2 id="user-directory-heading">End users</h2>
          <span className="status-chip nums" data-tone="muted">
            {users.length} users
          </span>
        </div>
        {users.length === 0 ? (
          <p className="aside">No end users are stored yet.</p>
        ) : (
          <div
            className="table-wrap"
            role="region"
            tabIndex={0}
            aria-labelledby="user-directory-caption"
          >
            <table>
              <caption id="user-directory-caption">Saved end users</caption>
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
                {users.map((row, index) => (
                  <UserRow
                    key={`${row.id}:${row.remaining}`}
                    origin={origin}
                    csrf={session.csrf}
                    id={row.id}
                    embedderId={row.embedderId}
                    consumed={row.consumed}
                    remaining={row.remaining}
                    index={index}
                    onSessionUpdate={onSessionUpdate}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
