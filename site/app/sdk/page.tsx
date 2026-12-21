import type { Metadata } from "next";
import Link from "next/link";
import { SITE_ORIGIN } from "@/lib/api-error";
import { EMBED_SNIPPET, VERSION } from "@/lib/release";
import { GITHUB_ORG_URL, GITHUB_REPO_URL } from "@/lib/structured-data";

export const metadata: Metadata = {
  title: "Wormhole SDK & React Embed",
  description:
    "Official Wormhole SDK and <WormholeFrame> React/TypeScript embed component for rendering rewritten http and https pages inside an isolated iframe on Wormhole's origin.",
  keywords: [
    "Wormhole SDK",
    "WormholeFrame",
    "React iframe proxy component",
    "@wormhole/embed",
    "Wormhole TypeScript SDK",
  ],
  alternates: {
    canonical: `${SITE_ORIGIN}/sdk`,
  },
};

export default function SdkPage() {
  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">Developer Tools · v{VERSION}</p>
          <h1>Wormhole SDK &amp; React Embed</h1>
          <p className="lede">
            Render proxied websites in your application with{" "}
            <code>&lt;WormholeFrame&gt;</code>: a minimal React/TypeScript and
            zero-bundler DOM embed component backed by Wormhole&apos;s server-side
            session API.
          </p>
          <div className="actions">
            <Link className="button primary" href="/docs/react-embed">
              Full Embed Guide
            </Link>
            <Link className="button" href="/docs/examples">
              Backend Code Examples
            </Link>
            <a className="button" href={`${GITHUB_REPO_URL}/tree/main/web/embed`}>
              View SDK on GitHub
            </a>
          </div>
        </header>

        <hr className="section-rule" />

        <section className="section" aria-labelledby="sdk-contract-heading">
          <h2 id="sdk-contract-heading">React component contract</h2>
          <p>
            <code>&lt;WormholeFrame&gt;</code> accepts only{" "}
            <code>sessionUrl</code> and <code>title</code>, so API secrets and
            billing stay out of the browser bundle.
          </p>
          <div className="code-card">
            <pre className="code-card-pre">
              <code>{`import { WormholeFrame } from "./WormholeFrame";

export function EmbeddedBrowser({ iframeUrl }: { iframeUrl: string }) {
  return ${EMBED_SNIPPET};
}`}</code>
            </pre>
          </div>
        </section>

        <section className="section" aria-labelledby="sdk-backend-heading">
          <h2 id="sdk-backend-heading">Server-side session minting</h2>
          <p>
            Your backend authenticates with <code>WORMHOLE_API_SECRET</code>{" "}
            (<code>whk_...</code>), creates a metered end user via{" "}
            <code>POST /v1/users</code>, and mints a short-lived{" "}
            <code>iframeUrl</code> via <code>POST /v1/sessions</code>.
          </p>
          <pre className="code-card-pre">
            <code>{`const userRes = await fetch("https://wormhole-api.internetbowser.com/v1/users", {
  method: "POST",
  headers: {
    Authorization: \`Bearer \${process.env.WORMHOLE_API_SECRET}\`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ remainingBytes: 10_485_760 }),
});
const user = await userRes.json();

const sessionRes = await fetch("https://wormhole-api.internetbowser.com/v1/sessions", {
  method: "POST",
  headers: {
    Authorization: \`Bearer \${process.env.WORMHOLE_API_SECRET}\`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ userId: user.id, ttlSeconds: 3600 }),
});
const session = await sessionRes.json(); // pass session.iframeUrl to <WormholeFrame />`}</code>
          </pre>
        </section>

        <section className="section" aria-labelledby="sdk-files-heading">
          <h2 id="sdk-files-heading">SDK &amp; embed files in the repository</h2>
          <p>
            <code>@wormhole/embed</code> is private to the repository and is not
            published on npm. Copy the file you need directly from{" "}
            <code>web/embed/</code> or <code>web/react/</code>. Wormhole ships
            typed React source, zero-bundler ESM + <code>.d.ts</code>{" "}
            declarations, and plain static-site DOM helpers:
          </p>
          <ul>
            <li>
              <code>web/embed/WormholeFrame.tsx</code>: React TypeScript component
              (<code>WormholeFrameProps</code>).
            </li>
            <li>
              <code>web/react/WormholeFrame.js</code> +{" "}
              <code>web/react/WormholeFrame.d.ts</code>: zero-bundler ESM module
              and TypeScript definitions.
            </li>
            <li>
              <code>web/embed/wormhole-frame.js</code>: vanilla DOM mount helper
              for static HTML pages.
            </li>
            <li>
              <code>web/url.js</code>: shared <code>buildSessionProxyUrl</code>{" "}
              URL validator and proxy path builder.
            </li>
          </ul>
        </section>

        <section className="section" aria-labelledby="sdk-links-heading">
          <h2 id="sdk-links-heading">Related resources</h2>
          <p className="aside">
            See the{" "}
            <Link href="/cli">Wormhole CLI</Link>,{" "}
            <Link href="/docs/api">Wormhole HTTP API Reference</Link>,{" "}
            <Link href="/docs/agent-prompts">AI Agent Setup Prompts</Link>,{" "}
            <a href="/openapi.json">OpenAPI 3.1 Spec</a>, and{" "}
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
