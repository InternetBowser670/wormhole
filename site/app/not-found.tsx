import Link from "next/link";

export default function NotFound() {
  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">HTTP 404</p>
          <h1>Page not found</h1>
          <p className="lede">
            The requested path does not exist on Wormhole. Use the links below
            to return home, read the documentation, or inspect the
            machine-readable API resources.
          </p>
        </header>

        <hr className="section-rule" />

        <section className="surface-card" aria-labelledby="not-found-resources">
          <div className="card-head">
            <h2 id="not-found-resources">Where to go next</h2>
            <span className="status-chip" data-tone="muted">
              404 Not Found
            </span>
          </div>
          <p className="aside">
            Automated agents requesting <code>Accept: text/markdown</code>{" "}
            receive a Markdown 404 response with links to docs,{" "}
            <code>/llms.txt</code>, <code>/openapi.json</code>, and{" "}
            <code>/sitemap.xml</code>.
          </p>
          <div className="actions">
            <Link className="button primary" href="/">
              Go to homepage
            </Link>
            <Link className="button" href="/docs">
              Read documentation
            </Link>
            <a className="button" href="/llms.txt">
              /llms.txt
            </a>
            <a className="button" href="/openapi.json">
              /openapi.json
            </a>
            <a className="button" href="/sitemap.xml">
              /sitemap.xml
            </a>
          </div>
        </section>
      </article>
    </div>
  );
}
