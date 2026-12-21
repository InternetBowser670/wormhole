import type { Metadata } from "next";
import { ChangelogNotes } from "@/components/changelog-notes";
import { VERSION } from "@/lib/release";

export const metadata: Metadata = {
  title: "Changelog",
  description:
    `Wormhole release history from 0.1.0 to ${VERSION}: v2 encrypted byte tunnel, browser-side TLS/JS/WASM rewriting, proxied WebSockets, custom domains, Hybrid Remote Chromium, and x402 billing.`,
};

export default function ChangelogPage() {
  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">Release history</p>
          <h1>Changelog</h1>
          <p className="lede">
            Versioning starts at 0.1.0. The current version is{" "}
            <span className="nums">{VERSION}</span>, shipping the v2 encrypted
            browser engine, proxied WebSockets, and x402 operator billing
            alongside the v1 fallback.
          </p>
        </header>
        <hr className="section-rule" />
        <ChangelogNotes />
      </article>
    </div>
  );
}
