import { GoogleSignIn } from "@/components/google-sign-in";
import { fixtureOperator } from "@/lib/dashboard";

export function EmbedderDashboard({ origin }: { origin: string }) {
  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">Dashboard</p>
          <h1>Embedder dashboard</h1>
          <p className="lede">
            Embedders sign in with Google. A successful sign-in stores the Google
            subject, the email, and the display name when Google sends one.
          </p>
          <p className="aside">
            Visitors are not accounts and do not get a password. Payment is not in
            this release. Admin tools are shown only to accounts listed in the
            SQLite <code>admins</code> table on the Wormhole server.
          </p>
        </header>

        <hr className="section-rule" />

        <div className="dash-grid">
          <section className="surface-card" aria-labelledby="sign-in-heading">
            <div className="card-head">
              <h2 id="sign-in-heading">Sign in</h2>
              <span className="status-chip" data-tone={origin ? "on" : "muted"}>
                {origin ? "Live server" : "Static preview"}
              </span>
            </div>
            <p className="aside">
              {origin
                ? `Sign-in opens Google on ${origin}.`
                : "This site does not call a server yet. Sign-in runs on the Wormhole server."}
            </p>
            <div className="card-actions">
              <GoogleSignIn origin={origin} />
            </div>
            {origin ? (
              <p className="aside">
                <a href={`${origin}/dashboard/`}>Open the live dashboard</a> on the
                Wormhole server.
              </p>
            ) : null}
          </section>

          <section className="surface-card" aria-labelledby="identity-heading">
            <div className="card-head">
              <h2 id="identity-heading">Signed-in embedder</h2>
              <span className="status-chip" data-tone="muted">
                Fixture
              </span>
            </div>
            <p className="aside">
              This fixture is the identity a signed-in embedder sees. It is not a
              live session.
            </p>
            <dl className="dash-fields">
              <dt>Email</dt>
              <dd id="embedder-email">{fixtureOperator.email}</dd>
              <dt>Name</dt>
              <dd id="embedder-name">{fixtureOperator.name}</dd>
              <dt>Subject</dt>
              <dd id="embedder-subject">
                <code>{fixtureOperator.subject}</code>
              </dd>
            </dl>
          </section>
        </div>
      </article>
    </div>
  );
}
