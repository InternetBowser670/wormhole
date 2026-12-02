import type { Metadata } from "next";
import Link from "next/link";
import { AdminDashboard } from "@/components/admin-dashboard";
import { backendOrigin, canAccessAdminDashboard } from "@/lib/dashboard";

export const metadata: Metadata = {
  title: "Admin dashboard",
  description:
    "Restricted to saved admins listed in the Wormhole SQLite admins table.",
  robots: { index: false, follow: false },
};

export default function AdminPage() {
  const origin = backendOrigin();

  if (!canAccessAdminDashboard()) {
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

          <section className="surface-card restricted-card" aria-labelledby="restricted-next-heading">
            <div className="card-head">
              <h2 id="restricted-next-heading">Sign in on the Wormhole server</h2>
              <span className="status-chip" data-tone="muted">
                Not signed in as admin
              </span>
            </div>
            <p className="aside">
              Other embedders and visitors do not see the admin list, embedder
              accounts, or end-user directory. When you sign in with Google on
              the live Wormhole server, admin controls appear on{" "}
              <code>/dashboard/</code> only if your email or Google subject is
              stored in <code>admins</code>.
            </p>
            <div className="actions">
              {origin ? (
                <a className="button primary" href={`${origin}/auth/google`}>
                  Sign in with Google
                </a>
              ) : (
                <Link className="button primary" href="/dashboard">
                  Go to embedder dashboard
                </Link>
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

  return <AdminDashboard origin={origin} />;
}
