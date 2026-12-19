import Link from "next/link";
import {
  CookieBoundaryGraphic,
  DualPathTopologyGraphic,
  FeatureCalloutIcon,
  HandoffStepIcon,
} from "./oauth-graphics";
import styles from "./oauth-architecture.module.css";

const topologyPoints = [
  {
    title: "Cheap by default",
    body: (
      <>
        TLS, rewriting, and WebSockets stay local over <code>/t/&lt;token&gt;/mux</code> with zero
        Chromium cost.
      </>
    ),
  },
  {
    title: "Unmodified Chromium",
    body: (
      <>
        Real Chrome UA, <code>Sec-CH-UA</code>, and desktop metrics pass Google’s checks via CDP.
      </>
    ),
  },
  {
    title: "Forced SSRF & meter lock",
    body: "All traffic exits Wormhole’s loopback guard proxy and bills atomically.",
  },
] as const;

const stages = [
  {
    step: "01",
    icon: "browse" as const,
    route: "/t/…/mux",
    title: "Browse on v2",
    body: "Pages load through the local encrypted tunnel and cookie jar.",
    tone: "ok" as const,
  },
  {
    step: "02",
    icon: "detect" as const,
    route: "/r/…/capabilities",
    title: "Detect auth origin",
    body: (
      <>
        Google sign-in triggers a switch to <code>#remote=</code> inside the iframe.
      </>
    ),
    tone: "accent" as const,
  },
  {
    step: "03",
    icon: "hydrate" as const,
    route: "v2-cookies-export",
    title: "Hydrate Chromium",
    body: "Session cookies seed a fresh, temporary browser profile.",
    tone: "accent" as const,
  },
  {
    step: "04",
    icon: "stream" as const,
    route: "/r/…/ws",
    title: "Stream & guard",
    body: "Live JPEG frames stream over WS via the SSRF egress proxy.",
    tone: "accent" as const,
  },
  {
    step: "05",
    icon: "return" as const,
    route: "handoff → v2",
    title: "Return to v2",
    body: "Google cookies stay behind; app cookies resume on v2.",
    tone: "ok" as const,
  },
] as const;

const boundaryZones = [
  {
    label: "1. v2 → Chromium",
    tag: "Network.setCookies",
    tone: "default" as const,
    body: (
      <>
        Exports <code>state</code>, PKCE, and CSRF cookies so the OAuth handshake stays valid.
      </>
    ),
  },
  {
    label: "2. Ephemeral sandbox",
    tag: "Temp profile",
    tone: "accent" as const,
    body: "Stays in Chromium across Google apps; temp profile deletes on exit.",
  },
  {
    label: "3. Filter gate → v2",
    tag: "v2-cookies-import",
    tone: "ok" as const,
    body: "Strips Google login cookies and returns only relying-app cookies to v2.",
  },
] as const;

const stayOrigins = [
  "accounts.google.com",
  "myaccount.google.com",
  "mail.google.com",
  "drive.google.com",
  "docs.google.com",
  "calendar.google.com",
] as const;

const pillars = [
  {
    icon: "virtual-popups" as const,
    title: "Other OAuth stays on v2",
    body: "GitHub, Discord, and Microsoft use in-frame virtual popups sharing the same Service Worker and cookie jar.",
  },
  {
    icon: "fallback-tab" as const,
    title: "External tab fallback",
    body: (
      <>
        With <code>--remote-chromium</code> off, Google sign-in falls back to <code>#google=</code>{" "}
        new-tab handoff with isolated cookies.
      </>
    ),
  },
  {
    icon: "byte-meter" as const,
    title: "Bounded & metered",
    body: (
      <>
        Proxied sockets and <code>WH\x01</code> frames debit budgets together, closing at zero and
        reaping idle profiles.
      </>
    ),
  },
] as const;

export function OAuthArchitecture() {
  return (
    <section className={`section ${styles.wrap}`} aria-labelledby="oauth-title">
      <div className={`home-intro ${styles.leadBlock}`} data-reveal>
        <p className="eyebrow">Google OAuth &amp; Hybrid Auth</p>
        <h2 id="oauth-title">Google sign-in works inside the frame.</h2>
        <p className={`aside ${styles.leadCopy}`}>
          Wormhole keeps ordinary browsing fast on its v2 encrypted tunnel and spawns unmodified
          Chromium only for Google Accounts — behind the same{" "}
          <code>&lt;WormholeFrame /&gt;</code>.
        </p>
      </div>

      {/* Chapter A — Fig. 04: Dual-Path Topology */}
      <figure
        className={styles.chapter}
        data-reveal
        aria-labelledby="oauth-fig-04"
      >
        <div className={styles.chapterHead}>
          <div className={styles.titleGroup}>
            <span className={styles.badge}>System Topology</span>
            <h3 id="oauth-fig-04" className={styles.chapterTitle}>
              Dual-path routing: v2 tunnel &amp; on-demand Chromium
            </h3>
          </div>
          <span className={styles.figNum}>Fig. 04</span>
        </div>

        <div className={styles.artPanel} role="region" aria-label="Scrollable dual-path topology diagram" tabIndex={0}>
          <DualPathTopologyGraphic />
        </div>
        <p className={styles.scrollHint} aria-hidden="true">
          Swipe diagram horizontally →
        </p>

        <ul className={styles.openGrid}>
          {topologyPoints.map((point) => (
            <li key={point.title} className={styles.openItem}>
              <h4>{point.title}</h4>
              <p>{point.body}</p>
            </li>
          ))}
        </ul>
      </figure>

      {/* Chapter B — Fig. 05: 5-Step Handoff Flow */}
      <figure
        className={styles.chapter}
        data-reveal
        aria-labelledby="oauth-fig-05"
      >
        <div className={styles.chapterHead}>
          <div className={styles.titleGroup}>
            <span className={styles.badge}>Handoff Flow</span>
            <h3 id="oauth-fig-05" className={styles.chapterTitle}>
              Five steps from v2 to Google sign-in and back
            </h3>
          </div>
          <span className={styles.figNum}>Fig. 05</span>
        </div>

        <div className={styles.flowWrap}>
          <ol className={styles.sequence}>
            {stages.map((item, index) => (
              <li
                key={item.step}
                className={`${styles.stage} ${
                  item.tone === "accent"
                    ? styles.stageAccent
                    : styles.stageOk
                }`}
              >
                <div className={styles.stageTop}>
                  <span
                    className={`${styles.stageNum} ${
                      item.tone === "ok" ? styles.stageNumOk : ""
                    }`}
                  >
                    {item.step}
                  </span>
                  {index < stages.length - 1 && (
                    <span className={styles.stageConnector} aria-hidden="true" />
                  )}
                </div>

                <div className={styles.stageIconWrap} aria-hidden="true">
                  <HandoffStepIcon step={item.icon} />
                </div>

                <div className={styles.stageBody}>
                  <h4>{item.title}</h4>
                  <p>{item.body}</p>
                </div>

                <span className={styles.routeChip}>{item.route}</span>
              </li>
            ))}
          </ol>
        </div>
      </figure>

      {/* Chapter C — Fig. 06: Cookie Isolation Boundary */}
      <figure
        className={styles.chapter}
        data-reveal
        aria-labelledby="oauth-fig-06"
      >
        <div className={styles.chapterHead}>
          <div className={styles.titleGroup}>
            <span className={`${styles.badge} ${styles.badgeOk}`}>Cookie Boundary</span>
            <h3 id="oauth-fig-06" className={styles.chapterTitle}>
              Google auth cookies never return to v2
            </h3>
          </div>
          <span className={styles.figNum}>Fig. 06</span>
        </div>

        <div className={`${styles.artPanel} ${styles.artPanelCompact}`} role="region" aria-label="Scrollable cookie isolation diagram" tabIndex={0}>
          <CookieBoundaryGraphic />
        </div>
        <p className={styles.scrollHint} aria-hidden="true">
          Swipe diagram horizontally →
        </p>

        <div className={styles.boundaryCaptions}>
          {boundaryZones.map((zone) => (
            <div
              key={zone.label}
              className={`${styles.captionCol} ${
                zone.tone === "accent"
                  ? styles.captionAccent
                  : zone.tone === "ok"
                    ? styles.captionOk
                    : ""
              }`}
            >
              <div className={styles.captionHead}>
                <span className={styles.captionTitle}>{zone.label}</span>
                <span
                  className={`${styles.captionTag} ${
                    zone.tone === "ok" ? styles.captionTagOk : ""
                  }`}
                >
                  {zone.tag}
                </span>
              </div>
              <p>{zone.body}</p>
            </div>
          ))}
        </div>

        <div className={styles.stayRow}>
          <span className={styles.stayLabel}>Stay-origins</span>
          <ul className={styles.stayList} aria-label="Google stay-origins kept inside Remote Chromium">
            {stayOrigins.map((origin) => (
              <li key={origin}>{origin}</li>
            ))}
          </ul>
        </div>
      </figure>

      {/* Chapter D — Technical Notes & Progressive Disclosure */}
      <div className={styles.notesChapter} data-reveal>
        <ul className={styles.detailGrid}>
          {pillars.map((pillar) => (
            <li key={pillar.title} className={styles.detailCard}>
              <div className={styles.detailIcon} aria-hidden="true">
                <FeatureCalloutIcon name={pillar.icon} />
              </div>
              <h3>{pillar.title}</h3>
              <p>{pillar.body}</p>
            </li>
          ))}
        </ul>

        <details className={styles.techDetails}>
          <summary className={styles.techSummary}>
            <span>Chromium flags, CDP &amp; cookie-filter details</span>
            <svg
              className={styles.techChevron}
              viewBox="0 0 16 16"
              width="16"
              height="16"
              fill="none"
              aria-hidden="true"
            >
              <path
                d="M4 6l4 4 4-4"
                stroke="currentColor"
                strokeWidth="1.75"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </summary>
          <dl className={styles.techGrid}>
            <div className={styles.techItem}>
              <dt>Chromium hardening &amp; egress lock</dt>
              <dd>
                Removes <code>AutomationControlled</code>, replaces <code>HeadlessChrome/</code> in
                User-Agent and <code>Sec-CH-UA</code> hints via CDP, reports desktop screen metrics,
                and forces all traffic through <code>--proxy-server=127.0.0.1:&lt;port&gt;</code>,{" "}
                <code>MAP * ~NOTFOUND</code>, and disabled non-proxied WebRTC UDP.
              </dd>
            </div>
            <div className={styles.techItem}>
              <dt>Cookie sync &amp; filter policy</dt>
              <dd>
                <code>Network.setCookies</code> hydrates existing <code>WormholeCookieJar</code>{" "}
                cookies into a temporary <code>--user-data-dir</code> deleted on exit. On{" "}
                <code>v2-cookies-import</code> back to <code>/frame/v2/&lt;token&gt;/</code>, Google
                auth/app cookies are stripped for third-party apps (or only login-endpoint cookies
                for Google/YouTube destinations).
              </dd>
            </div>
            <div className={styles.techItem}>
              <dt>Virtual popups &amp; origin scoping</dt>
              <dd>
                For non-Google IdPs on v2, <code>window.open</code> and{" "}
                <code>&lt;form target&gt;</code> open inside an in-frame virtual popup modal sharing
                the same Service Worker, <code>WormholeCookieJar</code>, origin-scoped{" "}
                <code>BroadcastChannel</code>, and preserved <code>MessageEvent.origin</code>.
              </dd>
            </div>
            <div className={styles.techItem}>
              <dt>Fallback &amp; metering limits</dt>
              <dd>
                When <code>GET /r/&lt;token&gt;/capabilities</code> reports{" "}
                <code>--remote-chromium</code> disabled, Google Accounts uses the{" "}
                <code>#google=</code> new-tab handoff. Proxied HTTP/CONNECT sockets and{" "}
                <code>WH\x01</code> frames debit end-user and embedder budgets atomically, closing
                with WebSocket <code>1008</code> at zero and reaping idle profiles after{" "}
                <code>idleSeconds</code>.
              </dd>
            </div>
          </dl>
        </details>

        <footer className={styles.foot}>
          <span>
            Same <code>&lt;WormholeFrame sessionUrl title /&gt;</code> embed contract — no client
            changes required.
          </span>
          <div className={styles.footLinks}>
            <Link href="/docs/react-embed#in-proxy-oauth">OAuth &amp; Remote Chromium docs</Link>
            <Link href="/docs/self-hosting#optional-hybrid-remote-chromium-operations--isolation">
              Self-hosting flags
            </Link>
          </div>
        </footer>
      </div>
    </section>
  );
}
