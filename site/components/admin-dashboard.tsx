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

function onOff(value: boolean) {
  return value ? "On" : "Off";
}

function RowButton({
  id,
  rowId,
  name,
  value,
  children,
}: {
  id: string;
  rowId: string;
  name: string;
  value: string;
  children: string;
}) {
  return (
    <button
      className="button"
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
      <td>{row.subject}</td>
      <td>
        <p className="flag">{onOff(row.admin)}</p>
        <LedgerForm className="cell-form" labelledBy={rowId} message={adminMessage}>
          <input type="hidden" name="subject" value={row.subject} />
          <div className="row-actions">
            <RowButton id={`grant-admin-${index}`} rowId={rowId} name="admin" value="1">
              Grant admin
            </RowButton>
            <RowButton id={`revoke-admin-${index}`} rowId={rowId} name="admin" value="0">
              Revoke admin
            </RowButton>
          </div>
        </LedgerForm>
      </td>
      <td>{onOff(row.unlimited)}</td>
      <td className="nums">{row.balance}</td>
      <td>
        <LedgerForm className="cell-form" labelledBy={rowId} message={unlimitedMessage}>
          <input type="hidden" name="subject" value={row.subject} />
          <div className="row-actions">
            <RowButton
              id={`grant-unlimited-${index}`}
              rowId={rowId}
              name="unlimited"
              value="1"
            >
              Grant unlimited access
            </RowButton>
            <RowButton
              id={`revoke-unlimited-${index}`}
              rowId={rowId}
              name="unlimited"
              value="0"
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
    <article className="stack">
      <header className="section">
        <p className="eyebrow">Dashboard</p>
        <h1>Admin dashboard</h1>
        <p className="lede">
          A saved admin sees the admin list, every saved embedder, and every end
          user.
        </p>
        <p>
          Other embedders do not see this directory. These rows are a fixture.
          This site does not write the SQLite ledger. Creating end users,
          minting browse sessions, and editing an embedder balance stay later.
          Payment is not in this release.
        </p>
        <p>
          Sign-in stays on the <Link href="/dashboard">embedder dashboard</Link>.
        </p>
        {origin ? (
          <p>
            <a href={`${origin}/dashboard/`}>Open the live dashboard</a> on the
            Wormhole server.
          </p>
        ) : null}
      </header>

      <section className="section" aria-labelledby="unlimited-heading">
        <LedgerForm
          id="unlimited-grant"
          className="dash-form"
          labelledBy="unlimited-heading"
          message={unlimitedMessage}
          statusId="grant-status"
        >
          <h2 id="unlimited-heading">Unlimited embed</h2>
          <label htmlFor="embedder-subject-input">Embedder subject</label>
          <input
            id="embedder-subject-input"
            name="subject"
            type="text"
            required
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
          />
          <div className="row-actions">
            <button
              className="button"
              id="grant-unlimited-subject"
              type="submit"
              name="unlimited"
              value="1"
              aria-labelledby="grant-unlimited-subject unlimited-heading"
            >
              Grant unlimited access
            </button>
            <button
              className="button"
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

      <section className="section" id="admin-list" aria-labelledby="admin-list-heading">
        <h2 id="admin-list-heading">Admins</h2>
        <ul className="admin-list">
          {fixtureAdmins.map((entry) => (
            <li key={entry}>{entry}</li>
          ))}
        </ul>
      </section>

      <section className="section" id="account-directory" aria-labelledby="embedder-directory-heading">
        <h2 id="embedder-directory-heading">Embedder accounts</h2>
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
                <th scope="col">Balance</th>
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

      <section className="section" id="user-directory" aria-labelledby="user-directory-heading">
        <h2 id="user-directory-heading">End users</h2>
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
                <th scope="col">Consumed</th>
                <th scope="col">Remaining</th>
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
                      {row.id}
                    </th>
                    <td>{row.embedderId}</td>
                    <td className="nums">{row.consumed}</td>
                    <td>
                      <LedgerForm className="cell-form" labelledBy={rowId} message={bytesMessage}>
                        <label id={labelId} htmlFor={inputId}>
                          Remaining bytes
                        </label>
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
                          className="button"
                          id={`save-remaining-${index}`}
                          type="submit"
                          aria-labelledby={`save-remaining-${index} ${rowId}`}
                        >
                          Save remaining bytes
                        </button>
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
  );
}
