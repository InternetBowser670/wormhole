import Link from "next/link";
import { CONTACT_EMAIL } from "@/lib/legal";
import { VERSION } from "@/lib/release";
import { GITHUB_ORG_URL, GITHUB_REPO_URL, ORG_HOMEPAGE_URL } from "@/lib/structured-data";

const LICENSE_URL = `${GITHUB_REPO_URL}/blob/HEAD/LICENSE`;

export function SiteFooter() {
  return (
    <footer className="site-footer">
      <div className="footer-bar">
        <p className="footer-primary">
          © 2026 InternetBowser · Wormhole <span className="nums">{VERSION}</span> ·{" "}
          <a href={ORG_HOMEPAGE_URL}>internetbowser.com</a>
        </p>
        <p className="footer-license">
          Commercial sites are permitted on the hosted service under the{" "}
          <Link href="/terms">Terms</Link>. The source and self-hosting stay under{" "}
          <a href={LICENSE_URL}>PolyForm Strict 1.0.0</a> (noncommercial; copies,
          changes, and forks are not allowed).
        </p>
        <nav className="footer-links" aria-label="Legal">
          <Link href="/terms">Terms</Link>
          <Link href="/privacy">Privacy</Link>
          <Link href="/abuse">Report abuse</Link>
        </nav>
        <nav className="footer-links" aria-label="Support and feedback">
          <a href={`mailto:${CONTACT_EMAIL}`}>Support</a>
          <Link href="/feedback">Send feedback</Link>
        </nav>
        <nav className="footer-links" aria-label="Developer resources">
          <Link href="/docs">Wormhole API Docs</Link>
          <Link href="/docs/api">HTTP API Reference</Link>
          <Link href="/cli">Wormhole CLI</Link>
          <Link href="/sdk">Wormhole SDK</Link>
          <a href="/llms.txt">/llms.txt</a>
          <a href="/openapi.json">/openapi.json</a>
          <a href={GITHUB_ORG_URL}>GitHub Org (InternetBowser670)</a>
          <a href={GITHUB_REPO_URL}>GitHub Repo</a>
        </nav>
      </div>
    </footer>
  );
}
