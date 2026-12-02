import Link from "next/link";
import { LedgerForm } from "@/components/ledger-form";
import {
  fixtureAdmins,
  fixtureEmbedders,
  fixtureUsers,
  type FixtureEmbedder,
} from "@/lib/dashboard";

const unlimitedMessage =
  "Unlimited embed is saved on the Wormhole server. This page does not write the ledger.";
const adminMessage =
  "Admin access is saved on the Wormhole server. This page does not write the ledger.";
const bytesMessage =
  "Remaining bytes are saved on the Wormhole server. This page does not write the ledger.";

const numberFormat = new Intl.NumberFormat("en-US");

function onOff(value: boolean) {
  return value ? "On" : "Off";
}

function RowButton({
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

function EmbedderRow({ row, index }: { row: FixtureEmbedder; index: number }) {
  const rowId = `embedder-row-${index}`;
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
        <div className="cell-stack">
          <span className="status-chip" data-tone={row.admin ? "on" : "muted"}>
            {onOff(row.admin)}
          </span>
          <LedgerForm className="cell-form" labelledBy={rowId} message={adminMessage}>
            <input type="hidden" name="subject" value={row.subject} />
            <div className="row-actions">
              <RowButton
                id={`grant-admin-${index}`}
                rowId={rowId}
                name="admin"
                value="1"
                muted={row.admin}
              >
                Grant admin
              </RowButton>
              <RowButton
                id={`revoke-admin-${index}`}
                rowId={rowId}
                name="admin"
                value="0"
                muted={!row.admin}
              >
                Revoke admin
              </RowButton>
            </div>
          </LedgerForm>
        </div>
      </td>
      <td>
        <span className="status-chip" data-tone={row.unlimited ? "on" : "muted"}>
          {onOff(row.unlimited)}
        </span>
      </td>
      <td className="nums align-end">{numberFormat.format(row.balance)} B</td>
      <td>
        <LedgerForm className="cell-form" labelledBy={rowId} message={unlimitedMessage}>
          <input type="hidden" name="subject" value={row.subject} />
          <div className="row-actions">
            <RowButton
              id={`grant-unlimited-${index}`}
              rowId={rowId}
              name="unlimited"
              value="1"
              muted={row.unlimited}
            >
              Grant unlimited access
            </RowButton>
            <RowButton
              id={`revoke-unlimited-${index}`}
              rowId={rowId}
              name="unlimited"
              value="0"
              muted={!row.unlimited}
            >
              Revoke unlimited access
            </RowButton>
          </div>
        </LedgerForm>
      </td>
    </tr>
  );
}

export function AdminDashboard({ origin }: { origin: string }) {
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
            Other embedders do not see this directory. These rows are a fixture.
            This site does not write the SQLite ledger. Creating end users,
            minting browse sessions, and editing an embedder balance stay later.
            Payment is not in this release. Sign-in stays on the{" "}
            <Link href="/dashboard">embedder dashboard</Link>.
          </p>
          {origin ? (
            <p className="aside">
              <a href={`${origin}/dashboard/`}>Open the live dashboard</a> on the
              Wormhole server.
            </p>
          ) : null}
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

          <section className="surface-card" id="admin-list" aria-labelledby="admin-list-heading">
            <div className="card-head">
              <h2 id="admin-list-heading">Admins</h2>
              <span className="status-chip nums" data-tone="muted">
                {fixtureAdmins.length} listed
              </span>
            </div>
            <p className="aside">
              Rows stored in the SQLite <code>admins</code> table by email or Google subject.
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
              <caption id="embedder-directory-caption">Fixture embedder accounts</caption>
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Email</th>
                  <th scope="col">Subject</th>
                  <th scope="col">Admin</th>
                  <th scope="col">Unlimited</th>
                  <th scope="col" className="align-end">Balance</th>
                  <th scope="col">Access</th>
                </tr>
              </thead>
              <tbody>
                {fixtureEmbedders.map((row, index) => (
                  <EmbedderRow key={row.subject} row={row} index={index} />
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
                  <th scope="col" className="align-end">Consumed</th>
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
                      <td className="nums align-end">{numberFormat.format(row.consumed)} B</td>
                      <td>
                        <LedgerForm
                          className="cell-form inline-bytes"
                          labelledBy={rowId}
                          message={bytesMessage}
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
