import Link from "next/link";

export function Hero() {
  return (
    <section className="hero" aria-labelledby="hero-title">
      <div className="hero-copy">
        <p className="eyebrow">Hosted web proxy</p>
        <h1 id="hero-title">A window through to another website.</h1>
        <p className="lede">
          Wormhole fetches an http or https page, rewrites the document and its
          styles, and serves that page in an iframe on its own origin.
        </p>
        <p className="aside">
          The embedder is who pays. End users do not pay and do not get a
          password. Payment is not in this release.{" "}
          <Link href="/dashboard">Embedder dashboard</Link> sign-in is Google.
          A saved admin uses the <Link href="/admin">admin dashboard</Link>.
        </p>
        <div className="actions">
          <Link className="button primary" href="#demo">
            Open the demo
          </Link>
          <Link className="button" href="/changelog">
            Read the changelog
          </Link>
        </div>
      </div>
      <figure className="aperture">
        <div className="bezel">
          <div className="bezel-bar" aria-hidden="true">
            <span className="dot" />
            <span className="dot" />
            <span className="dot" />
            <span className="bezel-url">fixture.local/page</span>
          </div>
          <div className="bezel-page" aria-hidden="true">
            <span className="fake-title" />
            <span className="fake-line" />
            <span className="fake-line short" />
            <span className="fake-line" />
            <span className="fake-block" />
          </div>
        </div>
        <figcaption>A framed page, the shape of the embed.</figcaption>
      </figure>
    </section>
  );
}
