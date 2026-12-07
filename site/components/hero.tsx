import Link from "next/link";
import { MotionToggle } from "@/components/motion-toggle";

export function Hero() {
  return (
    <section className="hero" aria-labelledby="hero-title">
      <div className="hero-copy">
        <div className="hero-kicker">
          <p className="eyebrow">Hosted web proxy · C++20</p>
          <MotionToggle />
        </div>
        <h1 id="hero-title">
          Wormhole, a hosted web proxy.
          <span className="hero-title-line">Inside an iframe.</span>
        </h1>
        <p className="lede">
          The visitor’s browser opens TLS to the target. Wormhole relays the
          encrypted bytes, and meters them.
        </p>
        <dl className="hero-facts">
          <div>
            <dt>Tunnel</dt>
            <dd>Ciphertext in. Ciphertext out.</dd>
          </div>
          <div>
            <dt>Rewrite</dt>
            <dd>HTML, CSS, and JavaScript run in the browser.</dd>
          </div>
          <div>
            <dt>Billing</dt>
            <dd>$12 / month includes 200 GB.</dd>
          </div>
        </dl>
        <div className="hero-notes">
          <p>
            Free Operator Trial: 10 minutes, or 40 MB. Whichever comes first.
          </p>
          <p>
            After that, overage is $0.03 / GB via x402 USDC on Base. End users
            never pay.
          </p>
          <p>
            <Link href="/dashboard">Embedder dashboard</Link> sign-in is Google.
            Source on{" "}
            <a href="https://github.com/InternetBowser670/wormhole">GitHub</a>{" "}
            (
            <a href="https://github.com/InternetBowser670">InternetBowser670</a>
            ).
          </p>
        </div>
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
        <div className="aperture-stage" aria-hidden="true">
          <span className="orbit orbit-glow" />
          <span className="orbit orbit-a">
            <span className="orbit-spark" />
            <span className="orbit-spark orbit-spark-far" />
          </span>
          <span className="orbit orbit-b">
            <span className="orbit-spark orbit-spark-warm" />
          </span>
          <span className="orbit orbit-c">
            <span className="orbit-spark" />
          </span>
        </div>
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
                Target TLS ends in the visitor’s browser.
              </p>
              <p className="bezel-doc-body">
                The Service Worker keeps the page, the cookies, and the
                scripts. Wormhole forwards ciphertext.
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
        <figcaption>A framed page. The shape of the embed.</figcaption>
      </figure>
    </section>
  );
}
