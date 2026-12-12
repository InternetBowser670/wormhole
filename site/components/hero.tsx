import Link from "next/link";
import styles from "@/app/page.module.css";

export function Hero() {
  return (
    <header>
      <div className={styles.cover}>
        <div className={styles.landscape} aria-hidden="true">
          <div className={styles.sky}>
            <div className={styles.disc} />
          </div>
          <svg className={styles.ridges} viewBox="0 0 1440 610" fill="none">
            <path pathLength="100" d="M-10 326 C142 296 213 321 329 365 S482 390 599 430 S743 478 870 450 S1062 423 1151 376 S1311 319 1450 401" />
            <path pathLength="100" d="M-10 495 C133 483 177 409 275 407 S446 494 619 513 S865 475 1030 420 S1219 460 1450 470" />
          </svg>
        </div>
        <h1 id="hero-title">
          <span className={styles.title}>Wormhole <em>v2</em></span>
          <span className={styles.subtitle}>A hosted web proxy. Inside an iframe.</span>
        </h1>
      </div>
      <div className={styles.intro}>
        <p className={styles.lead}>The visitor’s browser opens TLS to the target.</p>
        <p>Wormhole relays the encrypted bytes, and meters them.</p>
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
      </div>
    </header>
  );
}
