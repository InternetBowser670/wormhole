import Link from "next/link";
import { GoogleSignIn } from "@/components/google-sign-in";
import { fixtureOperator } from "@/lib/dashboard";

export function EmbedderDashboard({ origin }: { origin: string }) {
  return (
    <article className="stack">
      <header className="section">
        <p className="eyebrow">Dashboard</p>
        <h1>Embedder dashboard</h1>
        <p className="lede">
          Embedders sign in with Google. A successful sign-in stores the Google
          subject, the email, and the display name when Google sends one.
        </p>
        <p>
          Visitors are not accounts and do not get a password. Payment is not in
          this release. A saved admin uses the{" "}
          <Link href="/admin">admin dashboard</Link>.
        </p>
      </header>

      <section className="section" aria-labelledby="sign-in-heading">
        <h2 id="sign-in-heading">Sign in</h2>
        <p>
          {origin
            ? `Sign-in opens Google on ${origin}.`
            : "This site does not call a server yet. Sign-in runs on the Wormhole server."}
        </p>
        <GoogleSignIn origin={origin} />
        {origin ? (
          <p>
            <a href={`${origin}/dashboard/`}>Open the live dashboard</a> on the
            Wormhole server.
          </p>
        ) : null}
      </section>

      <section className="section" aria-labelledby="identity-heading">
        <h2 id="identity-heading">Signed-in embedder</h2>
        <p>
          This fixture is the identity a signed-in embedder sees. It is not a
          live session.
        </p>
        <dl className="dash-fields">
          <dt>Email</dt>
          <dd id="embedder-email">{fixtureOperator.email}</dd>
          <dt>Name</dt>
          <dd id="embedder-name">{fixtureOperator.name}</dd>
          <dt>Subject</dt>
          <dd id="embedder-subject">{fixtureOperator.subject}</dd>
        </dl>
      </section>
    </article>
  );
}
