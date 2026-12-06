import Link from "next/link";

export function Hero() {
  return (
    <section className="hero" aria-labelledby="hero-title">
      <div className="hero-copy">
        <p className="eyebrow">Hosted web proxy · C++20 + v2 Browser Engine</p>
        <h1 id="hero-title">Wormhole: a hosted web proxy in an iframe.</h1>
        <p className="lede">
          A window through to another website. Wormhole runs a v2 encrypted byte
          tunnel with browser-side TLS, HTML/CSS/JS rewriting, proxied
          WebSockets, and an isolated iframe—plus a server-side v1 fallback.
        </p>
        <p className="aside">
          Start with a free Operator Trial (10 min or 40 MB), then{" "}
          <strong>$12 / month</strong> for 200 GB ($0.03 / GB overage via x402
          USDC on Base). End users never pay.{" "}
          <Link href="/dashboard">Embedder dashboard</Link> sign-in is Google.{" "}
          Source on{" "}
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
              <span className="bezel-url">/frame/v2/demo/https://example.com</span>
              <span className="bezel-tag">v2</span>
            </div>
            <div className="bezel-page" aria-hidden="true">
              <p className="bezel-doc-title">Encrypted tunnel frame</p>
              <p className="bezel-doc-lead">
                Target TLS terminates in the visitor’s browser over Wormhole’s
                C++20 byte tunnel.
              </p>
              <p className="bezel-doc-body">
                HTML, CSS, JavaScript, and cookies stay inside the browser
                Service Worker—Wormhole forwards ciphertext and meters bytes.
              </p>
              <p className="bezel-doc-link-row">
                <span>Tunnel route: </span>
                <span className="bezel-doc-link">/t/&lt;token&gt;/example.com:443</span>
              </p>
              <div className="bezel-meta-strip">
                <span>TLS: browser</span>
                <span aria-hidden="true">·</span>
                <span>Rewriter: WASM + JS</span>
                <span aria-hidden="true">·</span>
                <span>$12 / 200 GB</span>
              </div>
            </div>
          </div>
        </div>
        <figcaption>A framed page, the shape of the embed.</figcaption>
      </figure>
    </section>
  );
}
