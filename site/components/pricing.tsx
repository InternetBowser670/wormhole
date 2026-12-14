import Link from "next/link";
import styles from "./pricing.module.css";

function Orbits() {
  return (
    <svg data-orbits="" className={styles.orbits} viewBox="0 0 340 340" aria-hidden="true">
      <g data-draw="" fill="none" stroke="currentColor">
        {Array.from({ length: 30 }, (_, i) => (
          <ellipse key={i} cx="170" cy="170" rx="156" ry="64" transform={`rotate(${i * 6} 170 170)`} />
        ))}
      </g>
    </svg>
  );
}

function Dial() {
  return (
    <svg className={styles.dial} viewBox="0 0 100 100" aria-hidden="true">
      <g stroke="currentColor" strokeWidth="2">
        {Array.from({ length: 60 }, (_, i) => (
          <path key={i} d={i % 5 ? "M50 5v5" : "M50 5v10"} transform={`rotate(${i * 6} 50 50)`} />
        ))}
      </g>
      <g data-draw="" stroke="var(--accent-fill)" strokeWidth="6" fill="none">
        <path d="M50 8 A42 42 0 0 1 86.37 29" />
        <path d="M50 50L77 34" strokeLinecap="round" strokeWidth="3" />
      </g>
      <circle cx="50" cy="50" r="4" fill="var(--accent-fill)" />
    </svg>
  );
}

export function Pricing() {
  return (
    <section className="section" aria-labelledby="limits-title">
      <div className="home-intro" data-reveal>
        <p className="eyebrow">Operator billing</p>
        <h2 id="limits-title">Pricing and current limits</h2>
      </div>
      <div className={styles.grid} data-reveal>
        <article className={styles.plan}>
          <Orbits />
          <h3>Operator plan</h3>
          <p className={styles.price}>$12 <span>/ month</span></p>
          <p>200 GB included. End users never pay.</p>
          <Link href="/dashboard" className="button">Open dashboard</Link>
        </article>

        <article className={styles.trial}>
          <Dial />
          <h3>Free Operator Trial</h3>
          <p className={styles.stat}>10 min <span>or</span> 40 MB</p>
          <p>Whichever comes first. Each account gets one trial. On v1, the trial excludes audio and video.</p>
        </article>

        <article className={styles.overage}>
          <h3>Extra traffic</h3>
          <p className={styles.stat}>$0.03 <span>/ GB</span></p>
          <p>Top up in the dashboard with USDC on Base using x402.</p>
        </article>

        <article className={styles.meter}>
          <h3>Byte limits</h3>
          <svg viewBox="0 0 480 40" aria-hidden="true">
            <g data-draw="" strokeWidth="4">
              {Array.from({ length: 60 }, (_, i) => (
                <path key={i} d={`M${i * 8 + 2} 40v-40`} stroke={i < 42 ? "var(--accent-fill)" : "var(--line-strong)"} />
              ))}
            </g>
          </svg>
          <p>Requests and responses count toward both budgets. On v2 we count encrypted bytes. At zero, new requests return HTTP 403 and open tunnels close with code 1008.</p>
        </article>

        <article className={styles.signin}>
          <svg viewBox="0 0 180 118" aria-hidden="true" fill="var(--bg-raised)" stroke="var(--line-strong)" strokeWidth="2">
            <rect x="6" y="7" width="134" height="90" rx="9" />
            <path d="M6 30h134" />
            <path d="M19 19h1m8 0h1m8 0h1" stroke="var(--muted)" strokeWidth="4" strokeLinecap="round" />
            <rect x="68" y="41" width="105" height="70" rx="9" fill="var(--accent-tint)" stroke="var(--accent-fill)" />
            <g data-draw="" fill="none" stroke="var(--link)" strokeWidth="3" strokeLinecap="round">
              <circle cx="108" cy="76" r="10" />
              <path d="M118 76h24v6m-9-6v9" />
            </g>
          </svg>
          <div>
            <h3>Separate sign-in sessions</h3>
            <p>Your browser’s personal Google cookies stay outside Wormhole. When Remote Chromium is enabled, Google sign-in runs inside an isolated ephemeral frame session and returns only app cookies to v2; when disabled, it opens in a separate tab.</p>
          </div>
        </article>
      </div>
    </section>
  );
}
