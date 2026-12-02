import type { Metadata } from "next";
import { Suspense } from "react";
import { connection } from "next/server";
import { StatusPanel } from "@/components/status-panel";
import { checkApiStatus } from "@/lib/status";

export const metadata: Metadata = {
  title: "Status",
  description:
    "Live reachability and running version of the Wormhole C++ proxy API.",
};

async function LiveStatus() {
  await connection();
  const snapshot = await checkApiStatus();
  return <StatusPanel initial={snapshot} />;
}

function StatusFallback() {
  return (
    <section className="surface-card status-hero-card" aria-busy="true">
      <div className="status-hero-top">
        <div className="status-hero-main">
          <span className="status-pill" data-tone="muted">
            <span className="status-dot" aria-hidden="true" />
            <span>Checking</span>
          </span>
          <h2 className="status-hero-title">Checking Wormhole API…</h2>
          <p className="aside">Contacting the configured backend server for live status and version.</p>
        </div>
      </div>
    </section>
  );
}

export default function StatusPage() {
  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">Service status</p>
          <h1>API status</h1>
          <p className="lede">
            Live reachability and running version reported by the Wormhole C++
            proxy server.
          </p>
        </header>
        <hr className="section-rule" />
        <Suspense fallback={<StatusFallback />}>
          <LiveStatus />
        </Suspense>
      </article>
    </div>
  );
}
