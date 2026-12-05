import Link from "next/link";

export function Hero() {
  return (
    <section className="hero" aria-labelledby="hero-title">
      <div className="hero-copy">
        <p className="eyebrow">Hosted web proxy · C++20 API</p>
        <h1 id="hero-title">Wormhole: a hosted web proxy in an iframe.</h1>
        <p className="lede">
          A window through to another website. Wormhole fetches an http or https
          page, rewrites HTML and CSS on the server, and serves that page in an
          isolated iframe on its own origin.
        </p>
        <p className="aside">
          The embedder is who pays. End users do not pay and do not get a
          password. Payment is not in this release.{" "}
          <Link href="/dashboard">Embedder dashboard</Link> sign-in is Google.{" "}
          Open-source on{" "}
          <a href="https://github.com/InternetBowser670/wormhole">GitHub</a> (
          <a href="https://github.com/InternetBowser670">InternetBowser670</a>).
        </p>
        <div className="actions">
          <Link className="button primary" href="#demo">
            Open the demo
          </Link>
          <Link className="button" href="/docs">
            Read API docs
          </Link>
          <Link className="button" href="/cli">
            Wormhole CLI
          </Link>
          <Link className="button" href="/sdk">
            React SDK
          </Link>
        </div>
      </div>

      <figure className="aperture">
        <div className="aperture-mat">
          <div className="bezel">
            <div className="bezel-bar" aria-hidden="true">
              <span className="bezel-dots">
                <span className="dot dot-accent" />
                <span className="dot dot-warm" />
                <span className="dot dot-stone" />
              </span>
              <span className="bezel-url">/p/demo/https://fixture.local/page</span>
              <span className="bezel-tag">v1</span>
            </div>
            <div className="bezel-page" aria-hidden="true">
              <p className="bezel-doc-title">Fixture page</p>
              <p className="bezel-doc-lead">
                A proxied document rendered inside its own origin frame.
              </p>
              <p className="bezel-doc-body">
                Stylesheets and relative URLs are rewritten before delivery.
              </p>
              <p className="bezel-doc-link-row">
                <span>Rewritten link: </span>
                <span className="bezel-doc-link">/p/demo/https://fixture.local/notes</span>
              </p>
              <div className="bezel-meta-strip">
                <span>Origin: wormhole</span>
                <span aria-hidden="true">·</span>
                <span>Cookies: server jar</span>
                <span aria-hidden="true">·</span>
                <span>Meter: active</span>
              </div>
            </div>
          </div>
        </div>
        <figcaption>A framed page, the shape of the embed.</figcaption>
      </figure>
    </section>
  );
}
