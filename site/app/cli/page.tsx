import type { Metadata } from "next";
import Link from "next/link";
import { SITE_ORIGIN } from "@/lib/api-error";
import { VERSION } from "@/lib/release";
import { GITHUB_ORG_URL, GITHUB_REPO_URL } from "@/lib/structured-data";

export const metadata: Metadata = {
  title: "Wormhole CLI",
  description:
    "Official Wormhole CLI (@internetbowser/wormhole-cli) for checking proxy server status, creating metered end users, minting browse sessions, building proxy URLs, and provisioning cluster backends.",
  keywords: [
    "Wormhole CLI",
    "@internetbowser/wormhole-cli",
    "wormhole-lb",
    "hosted web proxy CLI",
    "Wormhole API CLI",
  ],
  alternates: {
    canonical: `${SITE_ORIGIN}/cli`,
  },
};

export default function CliPage() {
  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">Developer Tools · v{VERSION}</p>
          <h1>Wormhole CLI</h1>
          <p className="lede">
            Official zero-dependency Node.js CLI (<code>@internetbowser/wormhole-cli</code>)
            for probing server health, creating metered end users, minting
            short-lived browse sessions, building <code>/p/&lt;token&gt;/</code>{" "}
            proxy URLs, and provisioning load-balanced backend VMs.
          </p>
          <div className="actions">
            <Link className="button primary" href="/docs/api">
              Wormhole HTTP API Reference
            </Link>
            <Link className="button" href="/dashboard">
              Generate API Secret
            </Link>
            <a className="button" href={`${GITHUB_REPO_URL}/tree/main/cli`}>
              View CLI on GitHub
            </a>
          </div>
        </header>

        <hr className="section-rule" />

        <section className="section" aria-labelledby="cli-install-heading">
          <h2 id="cli-install-heading">Run from repository checkout</h2>
          <p>
            <code>@internetbowser/wormhole-cli</code> is not currently published
            on npm, so install or run it from a repository clone. It requires
            Node.js 18 or newer with zero external npm dependencies:
          </p>
          <div className="code-card">
            <pre className="code-card-pre">
              <code>{`git clone ${GITHUB_REPO_URL}.git
cd wormhole
npm --prefix cli link
wormhole --help`}</code>
            </pre>
          </div>
          <p className="aside">
            You can also invoke it directly without linking via{" "}
            <code>node cli/bin/wormhole.mjs status</code>.
          </p>
        </section>

        <section className="section" aria-labelledby="cli-env-heading">
          <h2 id="cli-env-heading">Environment variables</h2>
          <p>
            Keep <code>WORMHOLE_API_SECRET</code> strictly on trusted servers or
            operator shells. Never embed it in client-side bundles.
          </p>
          <div className="code-card">
            <pre className="code-card-pre">
              <code>{`export WORMHOLE_API_ORIGIN="https://wormhole-api.internetbowser.com"
export WORMHOLE_API_SECRET="whk_your_embedder_secret"`}</code>
            </pre>
          </div>
        </section>

        <section className="section" aria-labelledby="cli-commands-heading">
          <h2 id="cli-commands-heading">Command reference</h2>
          <p>
            Pass <code>--json</code> to any command for structured machine-readable
            stdout suited for scripts and AI coding agents.
          </p>

          <h3>Check live API health and version</h3>
          <pre className="code-card-pre">
            <code>{`wormhole status
wormhole status --origin https://wormhole-api.internetbowser.com --json`}</code>
          </pre>

          <h3>Create a metered end user</h3>
          <pre className="code-card-pre">
            <code>{`wormhole users create --remaining-bytes 10485760 --json`}</code>
          </pre>

          <h3>Mint a browse session token</h3>
          <pre className="code-card-pre">
            <code>{`wormhole sessions create --user usr_7f9a3d02b1c4e8a9 --ttl 3600 --json`}</code>
          </pre>

          <h3>Build a proxied resource URL</h3>
          <pre className="code-card-pre">
            <code>{`wormhole proxy-url --token <session-token> https://example.com/`}</code>
          </pre>

          <h3>Provision or inspect load-balanced VMs</h3>
          <pre className="code-card-pre">
            <code>{`wormhole lb status
wormhole lb add ubuntu@10.0.0.12 --origin https://wormhole-api.example.com --lb-host ubuntu@10.0.0.5`}</code>
          </pre>
        </section>

        <section className="section" aria-labelledby="cli-links-heading">
          <h2 id="cli-links-heading">Related resources</h2>
          <p className="aside">
            Read the{" "}
            <Link href="/sdk">Wormhole SDK &amp; React Embed</Link>,{" "}
            <Link href="/docs">Wormhole API Documentation</Link>,{" "}
            <a href="/openapi.json">OpenAPI 3.1 Specification</a>,{" "}
            <a href="/llms.txt">/llms.txt</a>, and{" "}
            <a href={GITHUB_ORG_URL}>InternetBowser670 on GitHub</a>. For direct
            support, email{" "}
            <a href="mailto:internetbowsergd@gmail.com">
              internetbowsergd@gmail.com
            </a>
            .
          </p>
        </section>
      </article>
    </div>
  );
}
