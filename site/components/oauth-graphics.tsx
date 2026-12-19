import styles from "./oauth-graphics.module.css";

export type HandoffStep = "browse" | "detect" | "hydrate" | "stream" | "return";
export type FeatureCalloutName = "virtual-popups" | "fallback-tab" | "byte-meter";

interface DiagramProps {
  className?: string;
}

function joinClass(base: string, extra?: string) {
  return extra ? `${base} ${extra}` : base;
}

/**
 * Fig. 04 — Dual-path system topology showing ordinary v2 byte tunnel routing
 * alongside on-demand isolated Remote Chromium behind the same <WormholeFrame />.
 */
export function DualPathTopologyGraphic({ className }: DiagramProps) {
  return (
    <svg
      className={joinClass(styles.diagramSvg, className)}
      viewBox="0 0 880 320"
      width="880"
      height="320"
      role="img"
      aria-label="Dual-path Wormhole topology: WormholeFrame routes ordinary traffic over the v2 encrypted byte tunnel to app.example.com and automatically switches Google Accounts traffic to on-demand Remote Chromium through the SSRF egress guard."
    >
      <defs>
        <marker
          id="wh-topo-ok"
          viewBox="0 0 10 10"
          refX="8"
          refY="5"
          markerWidth="6"
          markerHeight="6"
          orient="auto-start-reverse"
        >
          <path d="M1 1.5L8.5 5L1 8.5Z" fill="var(--ok-ink)" />
        </marker>
        <marker
          id="wh-topo-accent"
          viewBox="0 0 10 10"
          refX="8"
          refY="5"
          markerWidth="6"
          markerHeight="6"
          orient="auto-start-reverse"
        >
          <path d="M1 1.5L8.5 5L1 8.5Z" fill="var(--accent-fill)" />
        </marker>
      </defs>

      {/* Column 1: Visitor Browser */}
      <g>
        <rect className={styles.panel} x="22" y="24" width="206" height="272" rx="14" />
        <path className={styles.windowLine} d="M22 54H228" />
        <circle className={styles.windowDot} cx="40" cy="39" r="2.7" />
        <circle className={styles.windowDot} cx="51" cy="39" r="2.7" />
        <circle className={styles.windowDot} cx="62" cy="39" r="2.7" />
        <text className={styles.headerMono} x="142" y="43">&lt;WormholeFrame /&gt;</text>

        {/* Top inner lane: v2 Service Worker */}
        <rect className={styles.panelOk} x="38" y="72" width="174" height="84" rx="10" />
        <circle className={styles.dotOk} cx="55" cy="103" r="4" />
        <text className={styles.label} x="67" y="108">v2 Worker</text>
        <text className={styles.sub} x="51" y="133">TLS · CookieJar</text>

        {/* Switch arc between lanes */}
        <path
          className={styles.edgeSwitch}
          d="M125 157V192"
          markerStart="url(#wh-topo-accent)"
          markerEnd="url(#wh-topo-accent)"
        />
        <rect className={styles.pillAccent} x="76" y="164" width="98" height="22" rx="11" />
        <text className={styles.pillTextAccent} x="125" y="179">auto switch</text>

        {/* Bottom inner lane: Remote Canvas Client */}
        <rect className={styles.panelAccent} x="38" y="194" width="174" height="84" rx="10" />
        <circle className={styles.dotAccent} cx="55" cy="225" r="4" />
        <text className={styles.label} x="67" y="230">Remote Canvas</text>
        <text className={styles.sub} x="51" y="255">WH\x01 · input</text>
      </g>

      {/* Column 2: Wormhole C++20 Server (always dark hardware surface) */}
      <g className={styles.chromeScope}>
        <rect className={styles.panelChrome} x="308" y="24" width="264" height="272" rx="14" />
        <path className={styles.chromeDivider} d="M308 54H572" />
        <text className={styles.chromeTitle} x="440" y="44">Wormhole C++20 Relay</text>

        {/* Top lane: v2 Byte Tunnel with signature rings + padlock */}
        <rect className={styles.chromeInsetOk} x="324" y="72" width="232" height="84" rx="10" />
        <text className={styles.chromeLaneLabel} x="338" y="92">Byte tunnel</text>
        <text className={styles.chromeRouteOk} x="542" y="92">/t/…/mux</text>
        <path className={styles.tunnelAxis} d="M342 126H538" />
        <g data-draw="">
          {Array.from({ length: 13 }, (_, i) => {
            const d = i - 6;
            const ry = 10 + d * d * 0.24;
            return (
              <ellipse
                key={i}
                className={styles.tunnelRing}
                cx={368 + i * 12}
                cy="126"
                rx={ry * 0.36}
                ry={ry}
              />
            );
          })}
        </g>
        <rect className={styles.lockBackdrop} x="427" y="109" width="26" height="33" rx="6" />
        <path className={styles.lockShackle} d="M435 123v-3a5 5 0 0 1 10 0v3" />
        <rect className={styles.lockBody} x="432" y="122" width="16" height="14" rx="3" />
        <circle className={styles.lockKeyhole} cx="440" cy="129" r="2" />

        {/* Bottom lane: Remote Chromium CDP + SSRF Shield + Meter */}
        <rect className={styles.chromeInsetAccent} x="324" y="194" width="232" height="84" rx="10" />
        <text className={styles.chromeLaneLabel} x="338" y="214">CDP + guard</text>
        <text className={styles.chromeRouteAccent} x="542" y="214">/r/…/ws</text>

        {/* Ephemeral viewport icon */}
        <rect className={styles.chromeIcon} x="342" y="229" width="46" height="32" rx="4" />
        <path className={styles.chromeIconSub} d="M342 238H388" />
        <path className={styles.chromePlay} d="M362 243L371 249L362 255Z" />

        <path className={styles.chromeDash} d="M393 245H419" />

        {/* SSRF shield icon */}
        <path
          className={styles.chromeIcon}
          d="M440 227L454 232V243C454 252 448 258.5 440 262C432 258.5 426 252 426 243V232Z"
        />
        <path className={styles.chromeIcon} d="M434.5 245L438.5 249L446 240.5" />

        <path className={styles.chromeDash} d="M461 245H487" />

        {/* Byte meter gauge icon */}
        <path className={styles.chromeIcon} d="M494 257A20 20 0 0 1 534 257" />
        <path className={styles.chromeIconSub} d="M500 257A14 14 0 0 1 528 257" />
        <path className={styles.chromeIcon} d="M514 257L524 242" />
        <circle className={styles.chromePlay} cx="514" cy="257" r="2.6" />
      </g>

      {/* Column 3: Upstream Targets */}
      <g>
        <rect className={styles.panelOk} x="652" y="62" width="206" height="104" rx="14" />
        <circle className={styles.dotOk} cx="674" cy="87" r="3.6" />
        <text className={styles.eyebrowOk} x="685" y="90.5">Ordinary Browsing</text>
        <text className={styles.label} x="668" y="117">app.example.com</text>
        <rect className={styles.pillOk} x="668" y="129" width="122" height="22" rx="11" />
        <text className={styles.pillTextOk} x="729" y="144">v2 tunnel · direct</text>

        <rect className={styles.panelAccent} x="652" y="184" width="206" height="104" rx="14" />
        <circle className={styles.dotAccent} cx="674" cy="209" r="3.6" />
        <text className={styles.eyebrowAccent} x="685" y="212.5">Google Auth Only</text>
        <text className={styles.label} x="668" y="239">accounts.google.com</text>
        <rect className={styles.pillAccent} x="668" y="251" width="112" height="22" rx="11" />
        <text className={styles.pillTextAccent} x="724" y="266">temp sandbox</text>
      </g>

      {/* Connecting Edges */}
      <g data-draw="">
        <path
          className={styles.edgeOk}
          d="M230 114H305"
          markerStart="url(#wh-topo-ok)"
          markerEnd="url(#wh-topo-ok)"
        />
        <path
          className={styles.edgeAccent}
          d="M230 236H305"
          markerStart="url(#wh-topo-accent)"
          markerEnd="url(#wh-topo-accent)"
        />
        <path
          className={styles.edgeOk}
          d="M574 114H649"
          markerStart="url(#wh-topo-ok)"
          markerEnd="url(#wh-topo-ok)"
        />
        <path
          className={styles.edgeAccent}
          d="M574 236H649"
          markerStart="url(#wh-topo-accent)"
          markerEnd="url(#wh-topo-accent)"
        />
      </g>

      {/* Edge Label Pills (opaque backdrops) */}
      <g>
        <rect className={styles.pill} x="234" y="83" width="68" height="22" rx="11" />
        <text className={styles.pillText} x="268" y="98">WSS mux</text>

        <rect className={styles.pill} x="231" y="205" width="74" height="22" rx="11" />
        <text className={styles.pillText} x="268" y="220">remote-v1</text>

        <rect className={styles.pill} x="580" y="83" width="64" height="22" rx="11" />
        <text className={styles.pillText} x="612" y="98">TLS 1.3</text>

        <rect className={styles.pill} x="574" y="205" width="76" height="22" rx="11" />
        <text className={styles.pillText} x="612" y="220">SSRF guard</text>
      </g>
    </svg>
  );
}

/**
 * Fig. 06 — Cookie isolation boundary showing app/PKCE hydration into an
 * ephemeral Chromium sandbox and the filter gate blocking Google auth cookies.
 */
export function CookieBoundaryGraphic({ className }: DiagramProps) {
  return (
    <svg
      className={joinClass(styles.diagramSvg, className)}
      viewBox="0 0 880 242"
      width="880"
      height="242"
      role="img"
      aria-label="Cookie isolation boundary: app and PKCE cookies hydrate an ephemeral Chromium sandbox from v2 CookieJar, then a filter gate blocks Google auth cookies while passing sanitized app cookies back to v2."
    >
      <defs>
        <marker
          id="wh-ck-ok"
          viewBox="0 0 10 10"
          refX="8"
          refY="5"
          markerWidth="6"
          markerHeight="6"
          orient="auto"
        >
          <path d="M1 1.5L8.5 5L1 8.5Z" fill="var(--ok-ink)" />
        </marker>
        <marker
          id="wh-ck-accent"
          viewBox="0 0 10 10"
          refX="8"
          refY="5"
          markerWidth="6"
          markerHeight="6"
          orient="auto"
        >
          <path d="M1 1.5L8.5 5L1 8.5Z" fill="var(--accent-fill)" />
        </marker>
      </defs>

      {/* Left Zone: v2 CookieJar */}
      <g>
        <rect className={styles.panel} x="24" y="34" width="186" height="162" rx="14" />
        {/* Jar cylinder */}
        <path
          className={styles.jarBody}
          d="M85 72V116C85 121.5 99.3 126 117 126C134.7 126 149 121.5 149 116V72"
        />
        <ellipse className={styles.jarBody} cx="117" cy="72" rx="32" ry="9" />
        <circle className={styles.cookieApp} cx="103" cy="100" r="6.5" />
        <circle className={styles.cookieAppDot} cx="103" cy="100" r="2" />
        <circle className={styles.cookieApp} cx="118" cy="109" r="6.5" />
        <circle className={styles.cookieAppDot} cx="118" cy="109" r="2" />
        <circle className={styles.cookieApp} cx="132" cy="98" r="6.5" />
        <circle className={styles.cookieAppDot} cx="132" cy="98" r="2" />
        <text className={styles.labelCenter} x="117" y="156">v2 CookieJar</text>
        <text className={styles.subCenter} x="117" y="177">state · PKCE · app</text>
      </g>

      {/* Hydrate Edge: v2 -> Sandbox */}
      <g data-draw="">
        <path
          className={styles.edgeAccent}
          d="M210 115H293"
          markerEnd="url(#wh-ck-accent)"
        />
      </g>
      <circle className={styles.cookieApp} cx="246" cy="115" r="7" />
      <circle className={styles.cookieAppDot} cx="246" cy="115" r="2.2" />
      <rect className={styles.pillAccent} x="217" y="81" width="72" height="22" rx="11" />
      <text className={styles.pillTextAccent} x="253" y="96">hydrate</text>

      {/* Center Zone: Ephemeral Sandbox */}
      <g>
        <rect className={styles.panelSandbox} x="296" y="28" width="228" height="174" rx="14" />
        <rect className={styles.pillAccent} x="362" y="17" width="96" height="22" rx="11" />
        <text className={styles.pillTextAccent} x="410" y="32">temp profile</text>

        {/* Mini Chromium window inside sandbox */}
        <rect className={styles.panel} x="320" y="56" width="180" height="86" rx="8" />
        <path className={styles.windowLine} d="M320 75H500" />
        <circle className={styles.windowDot} cx="334" cy="65.5" r="2.2" />
        <circle className={styles.windowDot} cx="343" cy="65.5" r="2.2" />
        <circle className={styles.windowDot} cx="352" cy="65.5" r="2.2" />

        {/* App cookie disc */}
        <circle className={styles.cookieApp} cx="368" cy="103" r="12" />
        <circle className={styles.cookieAppDot} cx="368" cy="103" r="3.4" />
        <text className={styles.subCenter} x="368" y="131">app</text>

        {/* Google auth cookie disc with lock glyph */}
        <circle className={styles.cookieGoogle} cx="452" cy="103" r="12" />
        <path className={styles.cookieGoogleMark} d="M448.5 102v-2.2a3.5 3.5 0 0 1 7 0v2.2" />
        <rect className={styles.cookieGoogleMark} x="447" y="102" width="10" height="7" rx="1.5" />
        <text className={styles.subCenter} x="452" y="131">google</text>

        <text className={styles.labelCenter} x="410" y="167">Temp Chromium</text>
        <text className={styles.subCenter} x="410" y="186">deleted on exit</text>
      </g>

      {/* Filter Gate Barrier */}
      <g>
        <rect className={styles.gateBar} x="590" y="28" width="12" height="174" rx="6" />
        {/* Hatch texture on lower blocked zone */}
        <path className={styles.gateHatch} d="M590 120L602 132M590 156L602 168M590 174L602 186" />
        {/* Open pass-through channel for sanitized cookies */}
        <rect className={styles.gateSlot} x="588" y="76" width="16" height="24" rx="3" />
        <text className={styles.gateCaption} x="596" y="220">Filter Gate</text>

        {/* Top path: Sanitized app cookies pass through */}
        <g data-draw="">
          <path
            className={styles.edgeOk}
            d="M524 88H665"
            markerEnd="url(#wh-ck-ok)"
          />
        </g>
        <circle className={styles.cookieApp} cx="560" cy="88" r="7" />
        <circle className={styles.cookieAppDot} cx="560" cy="88" r="2.2" />
        <rect className={styles.pillOk} x="557" y="45" width="78" height="22" rx="11" />
        <text className={styles.pillTextOk} x="596" y="60">sanitized</text>

        {/* Bottom path: Google auth cookies blocked at gate */}
        <g data-draw="">
          <path className={styles.edgeBlocked} d="M524 142H582" />
        </g>
        <circle className={styles.cookieGoogle} cx="556" cy="142" r="7" />
        <circle className={styles.stopBadge} cx="596" cy="142" r="12" />
        <path className={styles.stopX} d="M591.5 137.5L600.5 146.5M600.5 137.5L591.5 146.5" />
        <rect className={styles.pillBad} x="562" y="164" width="68" height="22" rx="11" />
        <text className={styles.pillTextBad} x="596" y="179">blocked</text>
      </g>

      {/* Right Zone: v2 Resumed */}
      <g>
        <rect className={styles.panelOk} x="670" y="34" width="186" height="162" rx="14" />
        <path
          className={styles.jarBodyOk}
          d="M731 72V116C731 121.5 745.3 126 763 126C780.7 126 795 121.5 795 116V72"
        />
        <ellipse className={styles.jarBodyOk} cx="763" cy="72" rx="32" ry="9" />
        <circle className={styles.cookieApp} cx="749" cy="100" r="6.5" />
        <circle className={styles.cookieAppDot} cx="749" cy="100" r="2" />
        <circle className={styles.cookieApp} cx="764" cy="109" r="6.5" />
        <circle className={styles.cookieAppDot} cx="764" cy="109" r="2" />
        <circle className={styles.cookieApp} cx="778" cy="98" r="6.5" />
        <circle className={styles.cookieAppDot} cx="778" cy="98" r="2" />
        {/* Check badge */}
        <circle className={styles.checkBadge} cx="797" cy="74" r="10.5" />
        <path className={styles.checkMark} d="M792.5 74L795.5 77L801.5 71" />
        <text className={styles.labelCenter} x="763" y="156">v2 Resumed</text>
        <text className={styles.subOkCenter} x="763" y="177">app cookies only</text>
      </g>
    </svg>
  );
}

/**
 * Fig. 05 — Bespoke 64x48 geometric vignettes for each of the 5 OAuth handoff steps.
 */
export function HandoffStepIcon({
  step,
  className,
}: {
  step: HandoffStep;
  className?: string;
}) {
  return (
    <svg
      className={joinClass(styles.stepIcon, className)}
      viewBox="0 0 64 48"
      width="64"
      height="48"
      aria-hidden="true"
    >
      {step === "browse" && (
        <>
          <ellipse className={styles.stepOk} cx="16" cy="24" rx="5" ry="15" />
          <ellipse className={styles.stepOk} cx="32" cy="24" rx="6.5" ry="18" />
          <ellipse className={styles.stepOk} cx="48" cy="24" rx="5" ry="15" />
          <path className={styles.stepStroke} strokeDasharray="2 3" d="M4 24H60" />
          <rect className={styles.nodeBackdrop} x="23" y="14" width="18" height="20" rx="4" />
          <path className={styles.stepOk} d="M28.5 23v-2.5a3.5 3.5 0 0 1 7 0V23" />
          <rect className={styles.stepOkSolid} x="27" y="22.5" width="10" height="8.5" rx="2" />
        </>
      )}

      {step === "detect" && (
        <>
          <path className={styles.stepStroke} strokeDasharray="3 3" d="M30 24H56" />
          <path className={styles.stepOk} d="M8 24H30" />
          <circle className={styles.stepOkSolid} cx="30" cy="24" r="3.2" />
          <path className={styles.stepAccent} d="M30 24C36 24 38 14 48 14" />
          <path className={styles.stepAccent} d="M44 10L49 14L44 18" />
          <path className={styles.stepAccent} d="M22 14A13 13 0 0 1 39 11" opacity="0.55" />
          <circle className={styles.stepAccentFill} cx="53" cy="14" r="4.5" />
          <circle className={styles.stepAccentSolid} cx="53" cy="14" r="1.8" />
          <circle className={styles.stepStroke} cx="53" cy="34" r="3" opacity="0.45" />
        </>
      )}

      {step === "hydrate" && (
        <>
          <rect className={styles.stepSurface} x="24" y="10" width="34" height="28" rx="5" />
          <path className={styles.stepStroke} d="M24 18H58" />
          <circle className={styles.windowDot} cx="30" cy="14" r="1.3" />
          <circle className={styles.windowDot} cx="35" cy="14" r="1.3" />
          <rect className={styles.stepAccentFill} x="30" y="23" width="22" height="10" rx="3" />
          <path className={styles.stepAccent} d="M12 24H28" />
          <path className={styles.stepAccent} d="M24.5 20.5L28.5 24L24.5 27.5" />
          <circle className={styles.stepOkFill} cx="11" cy="24" r="6" />
          <circle className={styles.stepOkSolid} cx="11" cy="24" r="2" />
        </>
      )}

      {step === "stream" && (
        <>
          <rect className={styles.stepSurface} x="8" y="8" width="42" height="30" rx="5" />
          <path className={styles.stepStroke} d="M8 16H50" />
          <circle className={styles.stepAccentSolid} cx="14" cy="12" r="1.5" />
          <path className={styles.stepAccent} d="M15 22H34M15 27H29M15 32H25" />
          <path
            className={styles.nodeBackdrop}
            d="M46 19L57 23V30.5C57 36 52.5 40 46 42C39.5 40 35 36 35 30.5V23Z"
          />
          <path
            className={styles.stepAccentFill}
            d="M46 21L55 24.5V30.5C55 34.8 51.3 38.2 46 40C40.7 38.2 37 34.8 37 30.5V24.5Z"
          />
          <path className={styles.stepAccent} d="M42.5 30.5L45 33L49.8 27.8" />
        </>
      )}

      {step === "return" && (
        <>
          <rect className={styles.stepSurface} x="29" y="6" width="6" height="36" rx="3" />
          <path className={styles.stepBad} d="M10 32H25" strokeDasharray="2.5 2.5" />
          <path className={styles.stepBad} d="M18 29.5L23 34.5M23 29.5L18 34.5" />
          <path className={styles.stepOk} d="M10 17H51" />
          <path className={styles.stepOk} d="M46.5 12.5L52 17L46.5 21.5" />
          <circle className={styles.stepOkFill} cx="15" cy="17" r="4.5" />
          <circle className={styles.stepOkSolid} cx="15" cy="17" r="1.6" />
          <circle className={styles.stepOkSolid} cx="52" cy="31" r="6.5" />
          <path className={styles.checkMark} d="M49 31L51.1 33.1L55 29" />
        </>
      )}
    </svg>
  );
}

/**
 * Crisp 24x24 geometric outline icons for the bottom callout pillars (zero emoji).
 */
export function FeatureCalloutIcon({
  name,
  className,
}: {
  name: FeatureCalloutName;
  className?: string;
}) {
  return (
    <svg
      className={joinClass(styles.featureIcon, className)}
      viewBox="0 0 24 24"
      width="24"
      height="24"
      aria-hidden="true"
    >
      {name === "virtual-popups" && (
        <>
          <rect x="2.5" y="4" width="14" height="11" rx="2.5" />
          <path d="M2.5 7.5H16.5" />
          <rect x="8.5" y="10.5" width="13" height="9.5" rx="2" fill="var(--bg-raised)" />
          <path d="M8.5 14H21.5" />
          <circle cx="11" cy="12.25" r="0.6" fill="currentColor" stroke="none" />
        </>
      )}

      {name === "fallback-tab" && (
        <>
          <path d="M14 4H20V10" />
          <path d="M11 13L20 4" />
          <path d="M19 14V18.5C19 19.6 18.1 20.5 17 20.5H5.5C4.4 20.5 3.5 19.6 3.5 18.5V7C3.5 5.9 4.4 5 5.5 5H10" />
        </>
      )}

      {name === "byte-meter" && (
        <>
          <path d="M3.5 17A8.5 8.5 0 0 1 20.5 17" />
          <path d="M7 17A5 5 0 0 1 17 17" opacity="0.55" />
          <path d="M12 17L15.8 10.8" />
          <circle cx="12" cy="17" r="1.4" fill="currentColor" stroke="none" />
          <path d="M3.5 19.5H20.5" />
        </>
      )}
    </svg>
  );
}
