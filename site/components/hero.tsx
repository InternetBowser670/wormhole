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
      <div className={styles.intro} data-reveal>
        <p className={styles.lead}>The visitor’s browser opens TLS to the target.</p>
        <p>Wormhole relays and meters the encrypted bytes.</p>
        <div className="actions">
          <Link className="button primary" id="demo" href="/demo">
            Open the demo
            <svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true">
              <path d="M3 13 13 3M4 3h9v9" fill="none" stroke="currentColor" strokeWidth="1.6" />
            </svg>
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
    </header>
  );
}
