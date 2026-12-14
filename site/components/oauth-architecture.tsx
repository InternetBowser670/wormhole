import Link from "next/link";
import styles from "./oauth-architecture.module.css";

const stages = [
  {
    step: "1",
    route: "/t/<token>/mux",
    title: "Browse on v2",
    body: "Ordinary pages load over the encrypted byte tunnel. Browser-side TLS, JS/CSS/HTML rewriting, and WormholeCookieJar run locally.",
    tone: "default" as const,
  },
  {
    step: "2",
    route: "/r/<token>/capabilities",
    title: "Detect auth origin",
    body: "Navigating to accounts.google.com (link, redirect, or popup) triggers a local switch to #remote= inside the same iframe.",
    tone: "accent" as const,
  },
  {
    step: "3",
    route: "v2-cookies-export",
    title: "Hydrate Chromium",
    body: "The Service Worker exports session cookies into an isolated Chromium with a fresh temp --user-data-dir and real Chrome UA/metrics.",
    tone: "accent" as const,
  },
  {
    step: "4",
    route: "/r/<token>/ws",
    title: "Stream & guard",
    body: "Chromium streams WH\\x01 JPEG frames over wormhole-remote-v1 while all traffic routes through Wormhole’s loopback SSRF egress proxy.",
    tone: "accent" as const,
  },
  {
    step: "5",
    route: "handoff -> v2",
    title: "Return to v2",
    body: "On OAuth callback to the relying app, Wormhole strips Google auth cookies, imports app cookies to WormholeCookieJar, and resumes v2.",
    tone: "ok" as const,
  },
] as const;

export function OAuthArchitecture() {
  return (
    <section className={`section ${styles.wrap}`} aria-labelledby="oauth-title">
      <div className={`home-intro ${styles.leadBlock}`} data-reveal>
        <p className="eyebrow">Google OAuth &amp; Hybrid Auth</p>
        <h2 id="oauth-title">Google sign-in works inside the frame.</h2>
        <p className="aside">
          Google Accounts rejects rewritten JavaScript proxies, while running full headless browsers
          for every page wastes server CPU and frame bandwidth. Wormhole pairs its fast v2 encrypted
          byte tunnel with on-demand <strong>Hybrid Remote Chromium</strong> behind the exact same{" "}
          <code>&lt;WormholeFrame /&gt;</code> contract.
        </p>
      </div>

      <figure
        className={styles.diagram}
        data-reveal
        aria-label="System architecture diagram showing dual-path routing between the v2 encrypted byte tunnel and on-demand Remote Chromium for Google OAuth"
      >
        <div className={styles.diagramHead}>
          <div className={styles.diagramTitleGroup}>
            <span className={styles.badge}>System Topology</span>
            <strong className={styles.diagramTitle}>
              Dual-path routing: v2 byte tunnel &amp; on-demand Remote Chromium
            </strong>
          </div>
          <span className={styles.figNum}>Fig. 04</span>
        </div>

        <div className={styles.svgFrame}>
          <svg viewBox="0 0 880 350" role="img" aria-label="Dual-path Wormhole architecture connecting the visitor iframe, C++20 server, isolated Chromium, and upstream targets">
            <defs>
              <marker id="wh-arrow-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 1 1 L 9 5 L 1 9 z" fill="var(--ok-ink)" />
              </marker>
              <marker id="wh-arrow-accent" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 1 1 L 9 5 L 1 9 z" fill="var(--accent-fill)" />
              </marker>
            </defs>

            {/* Left Column: Visitor Browser */}
            <rect className={styles.svgBox} x="24" y="24" width="232" height="302" rx="14" />
            <text className={styles.svgEyebrow} x="42" y="48">Visitor Browser</text>
            <text className={styles.svgLabel} x="42" y="68">&lt;WormholeFrame /&gt;</text>

            <rect className={styles.svgBoxOk} x="40" y="90" width="200" height="96" rx="10" />
            <text className={styles.svgLabel} x="54" y="113">v2 Service Worker</text>
            <text className={styles.svgSub} x="54" y="132">TLS 1.2/1.3 · JS/CSS</text>
            <text className={styles.svgSub} x="54" y="150">WormholeCookieJar</text>
            <text className={styles.svgSub} x="54" y="168">+ virtual OAuth popups</text>

            <rect className={styles.svgBoxAccent} x="40" y="206" width="200" height="98" rx="10" />
            <text className={styles.svgLabel} x="54" y="229">Remote Canvas Client</text>
            <text className={styles.svgSub} x="54" y="248">web/remote-client.js</text>
            <text className={styles.svgSub} x="54" y="266">WH\x01 JPEG stream</text>
            <text className={styles.svgSub} x="54" y="284">mouse · key · IME input</text>

            {/* Middle Column: Wormhole C++20 Server */}
            <rect className={styles.svgBoxChrome} x="324" y="24" width="232" height="302" rx="14" />
            <text className={styles.svgEyebrowChrome} x="342" y="48">Wormhole C++20 Server</text>
            <text className={styles.svgLabelChrome} x="342" y="68">Dual-Path Proxy</text>

            <rect className={styles.svgBox} x="340" y="90" width="200" height="96" rx="10" />
            <text className={styles.svgLabel} x="354" y="113">v2 Byte Tunnel</text>
            <text className={styles.svgSub} x="354" y="132">/t/&lt;token&gt;/mux</text>
            <text className={styles.svgSub} x="354" y="150">SSRF guard · EgressPool</text>
            <text className={styles.svgSub} x="354" y="168">Ciphertext-only relay</text>

            <rect className={styles.svgBoxAccent} x="340" y="206" width="200" height="98" rx="10" />
            <text className={styles.svgLabel} x="354" y="229">CDP + Egress Proxy</text>
            <text className={styles.svgSub} x="354" y="248">/r/&lt;token&gt;/ws</text>
            <text className={styles.svgSub} x="354" y="266">127.0.0.1:&lt;port&gt; proxy</text>
            <text className={styles.svgSub} x="354" y="284">Atomic meter · 1008 cap</text>

            {/* Right Column: Targets & Ephemeral Chromium */}
            <rect className={styles.svgBoxOk} x="624" y="24" width="232" height="142" rx="14" />
            <text className={styles.svgEyebrowOk} x="642" y="48">Ordinary Browsing</text>
            <text className={styles.svgLabel} x="642" y="70">app.example.com</text>
            <text className={styles.svgSub} x="642" y="94">v2 tunnel + browser</text>
            <text className={styles.svgSub} x="642" y="112">rewriter &amp; cookie jar.</text>
            <text className={styles.svgSub} x="642" y="132">Gets sanitized app</text>
            <text className={styles.svgSub} x="642" y="149">cookies on auto-return.</text>

            <rect className={styles.svgBoxAccent} x="624" y="184" width="232" height="142" rx="14" />
            <text className={styles.svgEyebrow} x="642" y="208">On-Demand · Ephemeral</text>
            <text className={styles.svgLabel} x="642" y="230">Chromium + Google</text>
            <text className={styles.svgSub} x="642" y="254">Temp --user-data-dir</text>
            <text className={styles.svgSub} x="642" y="272">Chrome UA + Sec-CH-UA</text>
            <text className={styles.svgSub} x="642" y="292">accounts.google.com</text>
            <text className={styles.svgSub} x="642" y="309">cookies stay isolated.</text>

            {/* Animated Connection Edges */}
            <g data-draw="">
              <path
                className={styles.svgEdgeDashed}
                d="M140 186 V206"
                markerStart="url(#wh-arrow-accent)"
                markerEnd="url(#wh-arrow-accent)"
              />
              <path
                className={styles.svgEdgeOk}
                d="M240 138 H338"
                markerStart="url(#wh-arrow-ok)"
                markerEnd="url(#wh-arrow-ok)"
              />
              <path
                className={styles.svgEdgeAccent}
                d="M240 255 H338"
                markerStart="url(#wh-arrow-accent)"
                markerEnd="url(#wh-arrow-accent)"
              />
              <path
                className={styles.svgEdgeOk}
                d="M540 120 H622"
                markerStart="url(#wh-arrow-ok)"
                markerEnd="url(#wh-arrow-ok)"
              />
              <path
                className={styles.svgEdgeAccent}
                d="M540 255 H622"
                markerStart="url(#wh-arrow-accent)"
                markerEnd="url(#wh-arrow-accent)"
              />
            </g>

            {/* Edge Tag Pills */}
            <rect className={styles.svgTag} x="257" y="114" width="66" height="18" rx="9" />
            <text className={styles.svgTagText} x="290" y="126">WSS mux</text>

            <rect className={styles.svgTag} x="254" y="231" width="72" height="18" rx="9" />
            <text className={styles.svgTagText} x="290" y="243">remote-v1</text>

            <rect className={styles.svgTag} x="556" y="96" width="56" height="18" rx="9" />
            <text className={styles.svgTagText} x="584" y="108">TLS 1.3</text>

            <rect className={styles.svgTag} x="550" y="231" width="68" height="18" rx="9" />
            <text className={styles.svgTagText} x="584" y="243">CDP + HTTP</text>
          </svg>
        </div>

        <div className={styles.legend}>
          <div className={styles.legendCard}>
            <strong>Cheap by default on v2</strong>
            <p>
              Ordinary browsing runs TLS, DOM/JS rewriting, and WebSockets in the visitor’s browser
              over <code>/t/&lt;token&gt;/mux</code> without spawning Chromium.
            </p>
          </div>
          <div className={styles.legendCard}>
            <strong>Hardened unmodified Chromium</strong>
            <p>
              Removes <code>AutomationControlled</code>, replaces <code>HeadlessChrome/</code> in User-Agent
              and <code>Sec-CH-UA</code> hints via CDP, and reports desktop screen metrics.
            </p>
          </div>
          <div className={styles.legendCard}>
            <strong>Forced SSRF &amp; meter lock</strong>
            <p>
              <code>--proxy-server=127.0.0.1:&lt;port&gt;</code>, <code>MAP * ~NOTFOUND</code>, and
              disabled non-proxied WebRTC UDP keep all Chromium traffic inside Wormhole’s guard and budget.
            </p>
          </div>
        </div>
      </figure>

      <figure
        className={styles.diagram}
        data-reveal
        aria-label="5-stage Google OAuth handoff sequence and cookie isolation boundary diagram"
      >
        <div className={styles.diagramHead}>
          <div className={styles.diagramTitleGroup}>
            <span className={`${styles.badge} ${styles.badgeOk}`}>Handoff &amp; Cookie Boundary</span>
            <strong className={styles.diagramTitle}>
              From v2 session to Google sign-in and back without leaking auth cookies
            </strong>
          </div>
          <span className={styles.figNum}>Fig. 05</span>
        </div>

        <div className={styles.sequenceGrid}>
          {stages.map((item) => (
            <div
              key={item.step}
              className={`${styles.stage} ${
                item.tone === "accent"
                  ? styles.stageAccent
                  : item.tone === "ok"
                    ? styles.stageOk
                    : ""
              }`}
            >
              <div className={styles.stageHead}>
                <span
                  className={`${styles.stageNum} ${
                    item.tone === "ok" ? styles.stageNumOk : ""
                  }`}
                >
                  {item.step}
                </span>
                <span className={styles.stageRoute}>{item.route}</span>
              </div>
              <h3>{item.title}</h3>
              <p>{item.body}</p>
            </div>
          ))}
        </div>

        <div className={styles.boundaryGrid}>
          <div className={styles.boundaryBox}>
            <div className={styles.boundaryTitle}>
              <span>1. v2 → Remote Chromium</span>
              <span className={styles.boundaryTag}>Network.setCookies</span>
            </div>
            <p>
              Exports existing target-site cookies from <code>WormholeCookieJar</code> so OAuth{" "}
              <code>state</code>, PKCE, and CSRF tokens survive the switch into Chromium.
            </p>
          </div>

          <div className={`${styles.boundaryBox} ${styles.boundaryBoxIsolated}`}>
            <div className={styles.boundaryTitle}>
              <span>2. Stay-origins &amp; isolation</span>
              <span className={styles.boundaryTag}>Ephemeral profile</span>
            </div>
            <p>
              Stays in Chromium across Google apps and deletes the temporary{" "}
              <code>--user-data-dir</code> on exit. Google auth credentials never return to v2:
            </p>
            <ul className={styles.boundaryList}>
              <li>accounts.google.com</li>
              <li>myaccount.google.com</li>
              <li>mail.google.com</li>
              <li>drive.google.com</li>
              <li>docs.google.com</li>
              <li>calendar.google.com</li>
            </ul>
          </div>

          <div className={`${styles.boundaryBox} ${styles.boundaryBoxReturned}`}>
            <div className={styles.boundaryTitle}>
              <span>3. Remote → v2 handoff</span>
              <span className={`${styles.boundaryTag} ${styles.boundaryTagOk}`}>
                v2-cookies-import
              </span>
            </div>
            <p>
              Filters out Google auth/app cookies when redirecting to a third-party app (or strips
              only login-endpoint cookies for Google/YouTube destinations) and resumes{" "}
              <code>/frame/v2/&lt;token&gt;/</code>.
            </p>
          </div>
        </div>

        <div className={styles.diagramFoot}>
          <span>
            Same <code>&lt;WormholeFrame sessionUrl title /&gt;</code> embed contract—no client changes
            required.
          </span>
          <div className={styles.diagramFootLinks}>
            <Link href="/docs/react-embed#in-proxy-oauth">OAuth &amp; Remote Chromium docs</Link>
            <Link href="/docs/self-hosting#optional-hybrid-remote-chromium-operations--isolation">
              Self-hosting flags
            </Link>
          </div>
        </div>
      </figure>

      <ul className={styles.detailGrid} data-reveal>
        <li className={styles.detailCard}>
          <h3>Other OAuth providers stay on v2</h3>
          <p>
            GitHub, Discord, Microsoft, and standard IdPs sign in directly on v2.{" "}
            <code>window.open</code> and <code>&lt;form target&gt;</code> popups open inside an
            in-frame virtual popup modal sharing the same Service Worker, <code>WormholeCookieJar</code>,
            origin-scoped <code>BroadcastChannel</code>, and preserved <code>MessageEvent.origin</code>.
          </p>
        </li>
        <li className={styles.detailCard}>
          <h3>Zero-overhead external tab fallback</h3>
          <p>
            Running on a small VPS with <code>--remote-chromium</code> off? When{" "}
            <code>GET /r/&lt;token&gt;/capabilities</code> reports disabled, Google Accounts
            automatically falls back to the <code>#google=</code> new-tab handoff while keeping
            the visitor’s outer browser cookies separate.
          </p>
        </li>
        <li className={styles.detailCard}>
          <h3>Bounded sessions &amp; byte metering</h3>
          <p>
            Both Chromium’s proxied HTTP/CONNECT sockets and streamed <code>WH\x01</code> frames
            debit the end-user and embedder budgets atomically, closing with WebSocket{" "}
            <code>1008</code> at zero and reaping idle profiles after <code>idleSeconds</code>.
          </p>
        </li>
      </ul>
    </section>
  );
}
