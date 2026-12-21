export type ReleaseNote = {
  id: string;
  title: string;
  body: string;
};

export type Release = {
  version: string;
  date: string;
  displayDate: string;
  summary: string;
  notes: ReleaseNote[];
};

export const releases: readonly Release[] = [
  {
    version: "2.3.8",
    date: "2026-12-20",
    displayDate: "20 December 2026",
    summary:
      "Complete the anti-slop UI, accessibility, copywriting, and code-comment audit fixes across the site, web engine UI, docs, and server comments.",
    notes: [
      {
        id: "v2-3-8-accessibility-and-contrast",
        title: "WCAG 1.4.11 borders, focus indicators, and 44px tap targets",
        body: "Raised --line-strong non-text border contrast above 3:1 in all dark and light themes, added :focus-within to docs search and full-contrast focus rings to the omnibox, extended :focus-visible to select/textarea/summary, raised tap targets to 44px, fixed ARIA semantics on theme toggle, tabs, search modal, diagrams, and web/frame/, added viewport and color-scheme meta tags to web/dashboard/, and added a hero ambient motion pause control with fetchPriority=\"high\" LCP image markup.",
      },
      {
        id: "v2-3-8-copy-and-hygiene",
        title: "Copy, factual alignment, DESIGN.md, and comment cleanup",
        body: "Removed em dashes and buzzwords across site, web, docs, and README copy; aligned demo and changelog descriptions with v2.3.x; added DESIGN.md; and trimmed decorative section banners, numbered workflow narration, and redundant catch comments without altering server or rewriter behavior.",
      },
    ],
  },
  {
    version: "2.3.7",
    date: "2026-12-19",
    displayDate: "19 December 2026",
    summary:
      "Update Terms for v2.3.x sign-in and commercial hosted use, clarify npm package status, and switch contact/support email to internetbowsergd@gmail.com.",
    notes: [
      {
        id: "v2-3-7-terms-update",
        title: "Updated Terms copy",
        body: "Updated /terms to reflect v2 in-proxy OAuth/Google sign-in and optional Hybrid Remote Chromium handoff, and updated POLICY_UPDATED to 19 December 2026.",
      },
      {
        id: "v2-3-7-commercial-license-and-support",
        title: "Commercial hosted-service licensing clarity and direct support",
        body: "Clarified across README.md, PLAN.md, /terms, and the site footer that commercial sites are permitted on the hosted service under /terms while source code and self-hosting remain under PolyForm Strict 1.0.0. Updated the contact/support/abuse email to internetbowsergd@gmail.com and added direct mailto links in the footer, /feedback form, /cli, /sdk, /llms.txt, and Markdown pages.",
      },
      {
        id: "v2-3-7-package-install-clarity",
        title: "CLI and SDK install status alignment",
        body: "Clarified across cli/README.md, /cli, /sdk, site/content/docs/react-embed.md, and agent/Markdown docs that @internetbowser/wormhole-cli and @wormhole/embed are not currently published on npm (use a repo checkout for the CLI and copy from web/embed/ or web/react/ for the embed component).",
      },
    ],
  },
  {
    version: "2.3.6",
    date: "2026-12-16",
    displayDate: "16 December 2026",
    summary:
      "Support multiple verified CNAME subdomains per embedder account with per-session host selection and strict cross-domain session isolation.",
    notes: [
      {
        id: "v2-3-6-multi-domain-storage",
        title: "Multi-domain custom-domain ledger, migration, and /internal/tls-check",
        body: "Added the embedder_custom_domains table (SQLite WAL and PostgreSQL) with per-embedder multi-domain support, global uniqueness on verified hostnames (409 Conflict), startup backfill from legacy embedders.custom_domain_* columns with is_default = 1, and sessions.custom_domain_host binding. Updated lookup_embedder_by_custom_domain_host, AuthContext's custom-domain cache, and Caddy's GET /internal/tls-check to serve any verified CNAME subdomain.",
      },
      {
        id: "v2-3-6-session-host-selection",
        title: "Per-session host selection on POST /v1/sessions and strict host enforcement",
        body: "POST /v1/sessions now accepts an optional host string to mint sessions bound to any verified custom domain owned by the authenticated embedder (returning 404 CUSTOM_DOMAIN_NOT_FOUND or 400 CUSTOM_DOMAIN_UNVERIFIED otherwise), falling back to the embedder's default verified domain or primary origin when omitted. /frame/*, /p/*, /t/* (including /t/<token>/mux), /r/<token>/capabilities, /r/<token>/ws, and v2 static assets enforce Host / trusted X-Forwarded-Host against the session's bound host (403 on cross-subdomain or primary-origin mismatch).",
      },
      {
        id: "v2-3-6-dashboard-multi-domain",
        title: "Multi-domain dashboard endpoints and UI",
        body: "Extended /dashboard/session with customDomains (while preserving customDomain for backward compatibility) and added multi-domain add/remove/verify/default management (/dashboard/domains, /dashboard/domain/verify with host, /dashboard/domain/default, and DELETE /dashboard/domain) with a 25-domain cap for non-admin accounts (unlimited for admins), reflected in site/components/embedder-dashboard.tsx and the self-hosted /dashboard/ UI.",
      },
    ],
  },
  {
    version: "2.3.5",
    date: "2026-12-14",
    displayDate: "14 December 2026",
    summary:
      "Pipeline Hybrid Remote Chromium screencast frames, coalesce client decoding and input, and enforce server-side FPS pacing with slow-client backpressure.",
    notes: [
      {
        id: "v2-3-5-remote-screencast-pipelining",
        title: "Pipelined Remote Chromium screencast, FPS pacing, and backpressure",
        body: "Decoupled CDP Page.screencastFrameAck from the visitor browser's decode/paint round-trip while enforcing --remote-chromium-fps (1..60) via server-side frame interval pacing and bounding slow clients (at most 6 unacked frames and 512 KiB outbound queue) with single-slot frame coalescing and cumulative ack handling. Also orders headless Emulation.setUserAgentOverride ahead of the initial Page.navigate and reduces DevTools startup polling to 10 ms.",
      },
      {
        id: "v2-3-5-remote-client-coalescing",
        title: "Client-side latest-frame coalescing, input throttling, and parallel startup",
        body: "Updated web/remote-client.js and web/frame/frame.js to drop superseded frames while a decode/draw is in flight, resize the canvas right before drawImage on an opaque 2D context, throttle mousemove (16 ms) and debounce ResizeObserver (80 ms), and open the /r/<token>/ws WebSocket in parallel with Service Worker readiness and cookie export.",
      },
    ],
  },
  {
    version: "2.3.4",
    date: "2026-12-14",
    displayDate: "14 December 2026",
    summary: "Open upstream connections concurrently on the shared v2 tunnel.",
    notes: [
      {
        id: "v2-3-4-parallel-mux",
        title: "Concurrent tunnel connections",
        body: "A slow upstream connection no longer pauses traffic on established streams while the proxy waits for the connection to open.",
      },
    ],
  },
  {
    version: "2.3.3",
    date: "2026-12-14",
    displayDate: "14 December 2026",
    summary:
      "Document in-frame Google OAuth and Hybrid Remote Chromium on the homepage with system topology and cookie-boundary diagrams.",
    notes: [
      {
        id: "v2-3-3-homepage-oauth-diagrams",
        title: "Homepage Google OAuth & Hybrid Remote Chromium architecture diagrams",
        body: "Added a dedicated homepage section with a dual-path system topology diagram (/t/<token>/mux vs /r/<token>/ws), a 5-stage handoff sequence, and a cookie-isolation boundary breakdown covering CDP cookie hydration, AutomationControlled/HeadlessChrome hardening, loopback SSRF egress proxying, post-auth auto-return, v2 virtual popups, and the #google= fallback. Updated the homepage pricing sign-in boundary card and Markdown view to match.",
      },
    ],
  },
  {
    version: "2.3.2",
    date: "2026-12-13",
    displayDate: "13 December 2026",
    summary:
      "Fix JS/WASM rewriter new-expression chaining, short-circuiting optional computed-member traps, and mux WINDOW flow-control credit loss on transferred buffers (fixing Discord /app and /channels/@me).",
    notes: [
      {
        id: "v2-3-2-new-expression-chaining",
        title: "Chain member/call expressions after new expressions and new.target",
        body: "parseNewExpression() in web/js-rewriter.js and server/src/wasm_rewriter/js_rewriter.cpp now continues through parseMemberOrCallChain() after new.target and parenthesized constructor calls (e.g. arr[new Date(r).getDay()], new Foo().location, new new Foo()[k]()), preventing premature expression termination and invalid SyntaxError output on complex bundles such as Discord's web.*.js.",
      },
      {
        id: "v2-3-2-optional-chain-short-circuit",
        title: "Short-circuiting optional computed-member traps (optGet / optCall / callPropMaybeFn / optCallMaybe)",
        body: "Rewriting optional-chained computed accesses like t?.messages[s.current % t.messages.length] to eager helper calls evaluated the index and argument expressions even when the optional base was nullish. Both the JS and WASM rewriters now emit curried native optional-call helpers (__wh$.optGet(base)?.(idx), __wh$.optCall(base)?.(idx, ...args), __wh$.callPropMaybeFn(base, idx)?.(...args), and __wh$.optCallMaybe(base)?.(idx)?.(...args)) backed by web/js-runtime.js, preserving strict ECMAScript short-circuiting alongside await/yield/this/arguments support.",
      },
      {
        id: "v2-3-2-mux-window-credit-transfer",
        title: "Preserve mux WINDOW credit when SW bridge transfers ArrayBuffers",
        body: "MuxStream._deliver() in web/mux.js read chunk.byteLength after invoking onData() listeners. Because web/frame/sw.js's attachMuxPort() transfers chunk.buffer over a MessagePort, chunk.byteLength detached to 0, sending WINDOW(0) and stalling proxied WebSockets (such as Discord's Gateway READY payload) at exactly 256 KiB. Capture byteLength before invoking listeners and copy outgoing send buffers in createMuxBridgeTransport() before transferring.",
      },
    ],
  },
  {
    version: "2.3.0",
    date: "2026-12-13",
    displayDate: "13 December 2026",
    summary:
      "Add Hybrid Remote Chromium: keep normal browsing on the low-cost v2 byte tunnel while handing off Google Accounts and configured auth origins to an isolated, SSRF-guarded Chromium viewport inside <WormholeFrame>.",
    notes: [
      {
        id: "v2-3-0-hybrid-remote-chromium",
        title: "On-demand Remote Chromium viewport inside <WormholeFrame>",
        body: "When --remote-chromium is enabled, navigating to accounts.google.com, configured --remote-chromium-origin hosts, or explicit ?mode=remote / ?transport=remote switches inside the existing iframe to an isolated per-session Chromium instance streamed over GET /r/<token>/ws (subprotocol wormhole-remote-v1) and web/remote-client.js, without changing <WormholeFrame sessionUrl title>. Ordinary browsing stays on the v2 encrypted byte tunnel (/t/<token>/...), and the external-tab #google= handoff remains active whenever Remote Chromium is disabled.",
      },
      {
        id: "v2-3-0-two-way-cookie-handoff",
        title: "Two-way v2 cookie hydration and post-auth auto-return",
        body: "Transitioning from v2 into Remote Chromium exports WormholeCookieJar entries into the fresh Chromium profile via CDP Network.setCookies. When authentication redirects back to a non-Google destination (outside --remote-chromium-stay-origin) or the visitor returns manually, Wormhole imports non-Google app cookies back into WormholeCookieJar, keeping Google auth cookies isolated inside Chromium, and resumes v2 browsing automatically.",
      },
      {
        id: "v2-3-0-ssrf-egress-and-metering",
        title: "Loopback SSRF egress proxy, atomic byte metering, and session lifecycle",
        body: "Each Remote Chromium session runs with an isolated temporary --user-data-dir, non-proxied WebRTC UDP disabled, and all traffic forced through Wormhole's per-session loopback HTTP/CONNECT proxy enforcing guard::check_host_port_with_addresses, EgressPool (--egress-ip / --egress-peer) rotation, anonymous --demo fixture locks, max_sessions / idle_seconds cleanup, and atomic byte metering (including streamed WH\\x01 frames) with WebSocket 1008 closure on exhaustion.",
      },
    ],
  },
  {
    version: "2.2.27",
    date: "2026-12-13",
    displayDate: "13 December 2026",
    summary: "Fix JS/WASM rewriter keyword token spacing and preserve direct eval() lexical scope.",
    notes: [
      {
        id: "v2-2-27-rewriter-token-spacing",
        title: "Separate adjacent tokens in the JS and WASM rewriters",
        body: "Insert a space when a rewritten expression immediately follows an identifier or keyword such as return[a][b], preventing merged identifiers like return__wh$.",
      },
      {
        id: "v2-2-27-direct-and-indirect-eval",
        title: "Preserve direct eval() lexical scope and cross-realm indirect eval",
        body: "Keep intrinsic window.eval intact so rewritten direct eval() calls retain access to local variables, while trapping indirect eval references (such as (0, eval), window.eval, and cross-frame contentWindow.eval) through runtime helpers.",
      },
    ],
  },
  {
    version: "2.2.26",
    date: "2026-12-13",
    displayDate: "13 December 2026",
    summary: "Open Google Accounts sign-in directly in your browser.",
    notes: [
      {
        id: "v2-2-26-google-accounts",
        title: "Google sign-in opens outside Wormhole",
        body: "When a page asks you to sign in with Google, the frame offers a link to accounts.google.com in a new tab. Your browser keeps that session separate from Wormhole. Google Search and dashboard sign-in are unchanged.",
      },
    ],
  },
  {
    version: "2.2.25",
    date: "2026-12-13",
    displayDate: "13 December 2026",
    summary: "Clarify the Tunnel illustration and space out homepage walkthrough transitions.",
    notes: [
      {
        id: "v2-2-25-tunnel-padlock",
        title: "Clearer padlock in the Tunnel illustration",
        body: "A solid padlock and an opaque backdrop separate the icon from the tunnel rings in both themes.",
      },
      {
        id: "v2-2-25-walkthrough-spacing",
        title: "Space between walkthrough slides",
        body: "A gutter separates adjacent steps as they slide across the homepage.",
      },
    ],
  },
  {
    version: "2.2.24",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Follow a session as you scroll and see pricing and limits at a glance.",
    notes: [
      {
        id: "v2-2-24-homepage",
        title: "A scroll-driven tour of Wormhole",
        body: "Scroll through Embed, Tunnel and Rewrite or jump to a step. The walkthrough stacks vertically for reduced motion and smaller screens where the full step would not fit. The homepage now shows all pricing details together and links directly to /demo.",
      },
    ],
  },
  {
    version: "2.2.23",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Show the embed-account sign-in prompt before the built-in fixture demo when signed out on /demo.",
    notes: [
      {
        id: "v2-2-23-demo-gate-first",
        title: "Account sign-in prompt before fixture fallback on /demo",
        body: "Signed-out visitors on /demo now see the Google embed-account sign-in card and free-tier specification first, with the built-in fixture demo rendered below.",
      },
    ],
  },
  {
    version: "2.2.22",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Align v2 TLS, HTTP/2, Client Hints, computed-member JS/WASM rewriting, and runtime stealth for end-to-end Google OAuth sign-in.",
    notes: [
      {
        id: "v2-2-22-network-stealth",
        title: "Chrome TLS 1.3, HTTP/2, and Client Hints alignment",
        body: "Adds RFC 8701 GREASE, Chrome TLS 1.3 extensions, and ClientHello padding in the browser TLS client; aligns HTTP/2 SETTINGS, connection/stream WINDOW_UPDATE, and pseudo-header order (:method, :authority, :scheme, :path) with Chrome; and synthesizes Sec-CH-UA* Client Hints (with per-origin Accept-CH persistence) and Upgrade-Insecure-Requests in the Service Worker.",
      },
      {
        id: "v2-2-22-rewriter-and-runtime-stealth",
        title: "Dynamic computed-member rewriting and runtime stealth",
        body: "Traps dynamic computed member accesses (obj[key]) across both the JavaScript and C++ WASM rewriters while preserving this-binding and optional chaining; masks Function.prototype.toString across patched native functions and descriptors; supports TrustedScript objects in eval/timers; scrubs proxy URLs and engine frames from Performance entries and Error stacks; and cleans bootstrap DOM and global markers after install.",
      },
    ],
  },
  {
    version: "2.2.21",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Run Google and third-party OAuth sign-in flows inside the embedded browser.",
    notes: [
      {
        id: "v2-2-21-in-proxy-oauth",
        title: "In-proxy Google and OAuth sign-in",
        body: "Embedded top-level navigations normalize Sec-Fetch-Dest to document so IdPs like accounts.google.com do not reject framed sign-in with 401/403, cross-origin CORS GET requests synthesize Origin (enabling Google Identity Services /gsi/status), and OAuth popups run inside in-frame virtual popup modals sharing the same Service Worker and cookie jar.",
      },
      {
        id: "v2-2-21-oauth-runtime-and-cookies",
        title: "Popup postMessage, storage relays, and navigation cookie persistence",
        body: "Preserves postMessage sender origin even when an OAuth popup closes immediately, virtualizes StorageEvent and BroadcastChannel by target origin (supporting storagerelay:// and popup auth relays), resolves Storage Access API checks in sandboxed iframes, and persists cookies before returning any navigation response including HTTP 200 callbacks.",
      },
    ],
  },
  {
    version: "2.2.20",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Keep embedded page scrolling inside the embedded browser instead of scrolling the host page.",
    notes: [
      {
        id: "v2-2-20-embedded-scroll-containment",
        title: "Scroll isolation for embedded frames",
        body: "Embedded frames now contain wheel and touch overscroll inside the proxied document, scope scrollIntoView and focus scrolling to containers within the embedded browser, and handle same-document fragment links and hash updates without scrolling the embedding page.",
      },
    ],
  },
  {
    version: "2.2.19",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Keep proxied login popups and redirect cookies in the browse session.",
    notes: [
      {
        id: "v2-2-19-login-popups",
        title: "Popup and redirect handling",
        body: "Sites can open a blank popup and set its destination later without leaving the proxy. The service worker saves cookies before returning a redirect and restores them before resuming a browse session.",
      },
    ],
  },
  {
    version: "2.2.18",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Submit Wormhole feedback from the website, HTTP API, or MCP.",
    notes: [
      {
        id: "v2-2-18-feedback",
        title: "Product feedback and admin triage",
        body: "Send a bug report or feature idea from the feedback page, HTTP API, or MCP tool. Saved admins can review reports and set their status and priority in the admin dashboard.",
      },
    ],
  },
  {
    version: "2.2.17",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Navigation and horizon artwork follow the selected theme.",
    notes: [
      {
        id: "v2-2-17-light-horizon",
        title: "Light mode across the whole page",
        body: "The black hole keeps its dark center and glowing rim as the landscape fades into the cream background. The navigation bar and mobile menu also use the selected colors.",
      },
    ],
  },
  {
    version: "2.2.16",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Keep native view transitions working in proxied Chromium frames.",
    notes: [
      {
        id: "v2-2-16-framed-scrollbar-capture",
        title: "Embedded playback with native animations",
        body: "On affected Chromium frames, Wormhole temporarily hides the classic viewport scrollbar during view transitions. Scrolling, native transitions and site animations remain enabled.",
      },
    ],
  },
  {
    version: "2.2.15",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Open proxied pages in a browser tab with native animations.",
    notes: [
      {
        id: "v2-2-15-standalone-browse",
        title: "Top-level playback through the same session",
        body: "Open a demo URL in a browser tab to work around Chromium renderer crashes during view transitions inside frames. Wormhole leaves the browser's animation and view-transition APIs intact.",
      },
    ],
  },
  {
    version: "2.2.14",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Run the site and proxy together for local browser testing.",
    notes: [
      {
        id: "v2-2-14-local-proxy-dev",
        title: "Local v2 playback testing",
        body: "The root development command builds the browser runtime and C++ server, then connects the dev demo to a loopback proxy with a disposable browse session.",
      },
    ],
  },
  {
    version: "2.2.13",
    date: "2026-12-12",
    displayDate: "12 December 2026",
    summary: "Framed view transitions pause and resume running animations.",
    notes: [
      {
        id: "v2-2-13-framed-view-transition-safety",
        title: "Preserve animation progress during capture",
        body: "The runtime temporarily pauses running animations around native view-transition capture in framed documents. The mitigation applies wherever the API is available and no longer uses a Chrome version cutoff.",
      },
    ],
  },
  {
    version: "2.2.12",
    date: "2026-12-11",
    displayDate: "11 December 2026",
    summary: "The docs architecture diagram fits narrow screens and zoomed layouts.",
    notes: [
      {
        id: "v2-2-12-docs-request-flow",
        title: "Readable request flow across screen sizes",
        body: "The request flow stacks its four stages and gives labels, descriptions, and API paths room to wrap inside each card.",
      },
    ],
  },
  {
    version: "2.2.11",
    date: "2026-12-11",
    displayDate: "11 December 2026",
    summary: "Pages load the WebAssembly rewriter when they first need it.",
    notes: [
      {
        id: "v2-2-11-lazy-page-rewriter",
        title: "Skip unused rewriter instances on reload",
        body: "The service worker still rewrites incoming content. Each page uses JavaScript for its first dynamic rewrite and starts WebAssembly in the background. Pages that only read cookies or update ordinary URLs never start a separate instance. The worker also reuses its engine cache handle.",
      },
    ],
  },
  {
    version: "2.2.10",
    date: "2026-12-11",
    displayDate: "11 December 2026",
    summary: "The homepage design now extends across the Wormhole site.",
    notes: [
      {
        id: "v2-2-10-site-theme",
        title: "One theme across the site",
        body: "Docs, dashboards, and other pages share the homepage typography, navigation, and colors. Dark is the default, and the theme switch remembers your choice across pages. Quickstart checklists wrap on narrow screens.",
      },
    ],
  },
  {
    version: "2.2.9",
    date: "2026-12-11",
    displayDate: "11 December 2026",
    summary: "Faster reloads and smaller proxy downloads.",
    notes: [
      {
        id: "v2-2-9-client",
        title: "Start the page runtime sooner",
        body: "Proxied documents preload the runtime as the browser starts parsing. Relative link updates reuse the session path. The frame no longer loads the rewriter just to encode URLs, and the server caches gzip versions of static engine files for browsers that accept them.",
      },
    ],
  },
  {
    version: "2.2.8",
    date: "2026-12-11",
    displayDate: "11 December 2026",
    summary: "Wormhole has a new product page with an animated illustration.",
    notes: [
      {
        id: "v2-2-8-homepage",
        title: "A new look for the homepage",
        body: "The homepage puts the browser demo in the header and keeps the session walkthrough, pricing and React embed together below the artwork. The illustration stays still when you prefer reduced motion.",
      },
    ],
  },
  {
    version: "2.2.7",
    date: "2026-12-11",
    displayDate: "11 December 2026",
    summary: "Faster proxy startup and less work on the main thread when pages update links and styles.",
    notes: [
      {
        id: "v2-2-7-client",
        title: "Lighter browser startup and DOM updates",
        body: "Automatic navigation leaves networking to the service worker. The worker loads a prebuilt page runtime and shares cached WebAssembly responses with the engine. Pages skip repeated document scans for the default base URL, bypass rewriting for plain styles and text, and reuse the current cookie string until it changes or expires.",
      },
    ],
  },
  {
    version: "2.2.6",
    date: "2026-12-11",
    displayDate: "11 December 2026",
    summary:
      "The rewriter module shipped with the 2.2.3 speedups now matches its source, so slower laptops start pages with a smaller memory footprint.",
    notes: [
      {
        id: "v2-2-6-rewriter-wasm-rebuild",
        title: "Rebuild web/rewriter-wasm.wasm from the committed source",
        body: "The checked-in rewriter module predated the final JavaScript rewrite fast-path edits. It is rebuilt with a 512 KiB stack and a 1 MiB initial heap, so it reserves about 1.6 MiB at start instead of 18.1 MiB. Rewrite output is byte-identical to 2.2.2 on the HTML, JavaScript, and unique-page bench fixtures, and unique pages rewrite at the same speed as before (about 0.29 ms per 256 KiB page).",
      },
    ],
  },
  {
    version: "2.2.5",
    date: "2026-12-11",
    displayDate: "11 December 2026",
    summary:
      "X and other sites with rotating CSRF cookies load their first feed without \"Something went wrong\" or a manual reload.",
    notes: [
      {
        id: "v2-2-5-csrf-cookie-sync",
        title: "Rotated cookies replace the page's seeded copy",
        body: "The page's document.cookie is seeded from the Service Worker jar as a host-only snapshot. When the site then rotated a cookie with a Domain attribute, such as X's ct0 CSRF token, the runtime kept both copies and document.cookie listed the stale one first. The site echoed that stale value in x-csrf-token while the jar sent the new cookie upstream, so X answered error 353 until the page was reloaded. A synced or script-set cookie now replaces the seeded copy of the same name. The runtime also calls navigator.serviceWorker.startMessages(), so cookie syncs apply before DOMContentLoaded instead of waiting for it.",
      },
    ],
  },
  {
    version: "2.2.4",
    date: "2026-12-09",
    displayDate: "9 December 2026",
    summary:
      "YouTube playback no longer crashes Chrome tabs with STATUS_BREAKPOINT when a video starts inside the proxy.",
    notes: [
      {
        id: "v2-2-4-view-transition-guard",
        title: "Guard framed view transitions on Chromium below 161",
        body: "Chromium kills the renderer when a subframe starts a view transition while a CSS animation is on the compositor. YouTube does that as playback starts. On Chromium below 161, framed documents now finish finite animations and pause infinite ones just before document.startViewTransition runs, play the view transition in full, and resume the paused animations once it is ready. Chrome 161 and later, top-level documents, and other browsers call the native method unchanged.",
      },
    ],
  },
  {
    version: "2.2.3",
    date: "2026-12-08",
    displayDate: "8 December 2026",
    summary:
      "Client WASM uses less memory, and TLS records run through a SIMD AES-GCM module when the browser can validate it.",
    notes: [
      {
        id: "v2-2-3-client-wasm",
        title: "Faster client WASM on slower machines",
        body: "net-wasm-simd.wasm seals and opens TLS records with bitsliced AES-GCM when WebAssembly.validate accepts WASM SIMD. Browsers that do not keep the scalar net-wasm.wasm module. WebCrypto remains the fallback when neither module is ready. The rewriter and protocol modules start with a smaller stack and heap. Custom domains and the engine cache serve the SIMD module.",
      },
    ],
  },
  {
    version: "2.2.1",
    date: "2026-12-07",
    displayDate: "7 December 2026",
    summary:
      "The hosted site publishes terms, a privacy policy, and an abuse process. A report is filed by email, and a session is stopped from the admin ledger.",
    notes: [
      {
        id: "v2-2-1-policies",
        title: "Terms, privacy, and abuse reports",
        body: "wormhole.internetbowser.com now publishes /terms, /privacy, and /abuse. The report form prepares an email to internetbowser670@gmail.com. The report is filed when that mailbox receives it. Stopping a session revokes admin and unlimited when those exemptions apply, sets the embedder balance to 0, and sets the end user's remaining bytes to 0.",
      },
    ],
  },
  {
    version: "2.2.0",
    date: "2026-12-07",
    displayDate: "7 December 2026",
    summary:
      "The service worker keeps one WebSocket per browse token and caches the rewriter, network, and protobuf WebAssembly modules plus the v2 runtime so a redirect does not download them again.",
    notes: [
      {
        id: "v2-2-0-engine-cache",
        title: "Cache engine files for the service worker version",
        body: "rewriter-wasm.wasm, net-wasm.wasm, proto-wasm.wasm, and /frame/v2-runtime.js are stored in a service-worker cache named with the same version as GET /status. A redirect in that version does not transfer those bodies again. The wasm responses carry a strong ETag and Cache-Control: no-cache, so a request that misses the service worker is a 304 when the bytes are unchanged. Activating a new version deletes the previous engine cache. Pages from the target site stay uncached. <WormholeFrame> still only takes sessionUrl and title.",
      },
      {
        id: "v2-2-0-mux",
        title: "Multiplex v2 tunnels on one WebSocket",
        body: "Each browse token opens GET /t/<token>/mux with subprotocol wormhole-tunnel-mux-v1. HTTP/2 sessions, pooled HTTP/1.1 connections, and proxied WebSockets are raw TCP streams on that socket, with a 256 KiB credit window in each direction. A refused open, a failed dial, or a byte-limit reset stays on that stream. Dedicated workers join the same socket through the service worker. Shared workers and runs without a service worker keep a direct /t/<token>/<host:port> socket. The shared socket closes after 60 seconds with no streams. v1 /p/ and the dashboard and API stay ordinary HTTP.",
      },
    ],
  },
  {
    version: "2.1.1",
    date: "2026-12-07",
    displayDate: "7 December 2026",
    summary:
      "Browsing no longer opens a tunnel whose destination is Wormhole itself. A second rewrite of a proxied page stays on the real site, and the server refuses a self-dial before it connects.",
    notes: [
      {
        id: "v2-1-1-self-tunnel",
        title: "Stop tunneling to the proxy origin",
        body: "Rewriting an already proxied URL unwrapped it only once, so the next pass targeted wormhole-api and opened wss://…/t/<token>/<proxy-host>:443. Each of those sockets dialed the public proxy again and ran a second TLS handshake back into the same process. Nested /frame/v2 URLs now collapse to the original site, same-origin proxy URLs are fetched directly, WebSockets to the proxy host use the browser socket, and authorize_tunnel returns 403 address refused for the public origin, the dashboard origin, and the session custom-domain host without dialing.",
      },
      {
        id: "v2-1-1-stream-and-reuse",
        title: "Stream the document and keep the TLS session",
        body: "HTML is rewritten and flushed at </head> so stylesheets and scripts start while the rest of the body is still arriving. Images and other non-rewritten bodies are streamed through without a copy into the WASM rewriter. The Service Worker compiles the rewriter and the runtime bundle during install, and the upstream fetch no longer waits for that compile. Repeat visits reuse the HTTP client, its HTTP/2 session, and its TLS tickets, and page WebSockets resume TLS against a shared session cache.",
      },
    ],
  },
  {
    version: "2.1.0",
    date: "2026-12-07",
    displayDate: "7 December 2026",
    summary:
      "The v2 browser engine loads pages through one HTTP/2 connection per origin, decrypts TLS records in WebAssembly, and rewrites dynamic JavaScript with the same WASM rewriter the Service Worker already uses.",
    notes: [
      {
        id: "v2-1-0-http2-and-wasm-tls",
        title: "HTTP/2 multiplexing and WASM AES-GCM",
        body: "HTTPS fetches offer ALPN h2 and, when the origin agrees, share one tunnel and one TLS session across concurrent requests. TLS 1.2 and 1.3 application data is sealed and opened in net-wasm in a single call per buffer, with WebCrypto kept as the fallback. HTTP/1.1 keep-alive is on by default for origins that do not speak HTTP/2. The Service Worker allows 64 in-flight fetches so a page is no longer capped at six serialized handshakes.",
      },
      {
        id: "v2-1-0-page-wasm-rewriter",
        title: "In-page WASM rewriter",
        body: "The classic runtime bundle now includes the real rewriter-wasm bridge and loads rewriter-wasm.wasm from the proxy origin, so innerHTML, eval, and dynamic scripts use the C++ rewriter instead of the JavaScript tokenizer.",
      },
    ],
  },
  {
    version: "2.0.2",
    date: "2026-12-07",
    displayDate: "7 December 2026",
    summary:
      "The v2 tunnel relay frames bytes in place, and the browser runs cookie, HTTP, and WebSocket scans plus a faster document rewriter in WebAssembly.",
    notes: [
      {
        id: "v2-0-2-tunnel-relay",
        title: "Faster v2 byte-tunnel relay",
        body: "The /t/<token>/... relay wraps downstream bytes with an unmasked WebSocket header in place, fills the backpressure window up to 1 MiB, unmasks client frames in one pass, and batches ledger updates to 8 MiB or 250 ms. Close codes, SSRF pinning, and payload-only metering stay the same. On the locked 8 MiB loopback bench the median rose from 807 MiB/s to 3147 MiB/s.",
      },
      {
        id: "v2-0-2-proto-wasm",
        title: "Cookie, chunked HTTP, and WebSocket framing in WebAssembly",
        body: "web/proto-wasm.wasm (server/src/wasm_proto/) parses Set-Cookie headers, selects Cookie headers, decodes chunked bodies, and encodes and decodes RFC 6455 frames. web/cookie-jar.js, web/http-client.js, and web/ws-client.js call it when the module is ready and keep the JavaScript path as the fallback. Custom domains serve /proto-wasm.js and /proto-wasm.wasm.",
      },
      {
        id: "v2-0-2-rewriter-wasm",
        title: "Faster v2 HTML and script rewriting",
        body: "The document rewriter writes one output buffer, prefixes canonical http and https URLs in place, and fast-scans simple location, top, and parent scripts. Scripts with calls, braces, modules, or an assignment to location still use the full parser. On the locked 256 KiB HTML bench, 50 production rewriteHtml calls fell from a median of 106.3 ms to 16.5 ms.",
      },
    ],
  },
  {
    version: "2.0.1",
    date: "2026-12-07",
    displayDate: "7 December 2026",
    summary:
      "Dashboard Google sign-in reads GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET from the environment, and no longer treats a following flag as the OAuth client id.",
    notes: [
      {
        id: "v2-0-1-oauth-env-client-id",
        title: "OAuth client credentials from the environment",
        body: "The server uses GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET when --google-client-id and --google-client-secret are omitted. A value that is another flag is ignored, so an empty systemd ${GOOGLE_CLIENT_ID} substitution cannot be sent to Google as client_id (401 invalid_client).",
      },
    ],
  },
  {
    version: "2.0.0",
    date: "2026-12-06",
    displayDate: "6 December 2026",
    summary:
      "Wormhole v2.0.0 ships the complete v2 browser engine (encrypted byte tunnel /t/<token>/..., browser-side TLS 1.2/1.3 and cookie jar, C++20/WASM HTML/CSS/URL/JS rewriting, runtime API virtualization, proxied ws:// and wss:// WebSockets, Operator Trial, and x402 v2 billing) alongside the v1 (/p/*) fallback.",
    notes: [
      {
        id: "v2-0-0-ws-client",
        title: "Proxied ws:// and wss:// WebSockets over the v2 tunnel (web/ws-client.js)",
        body: "Added web/ws-client.js (WormholeWebSocket, connectWebSocket, WebSocketFrameDecoder, encodeWebSocketFrame) implementing WHATWG WebSocket URL/protocol validation, HTTP/1.1 Upgrade: websocket handshake over WormholeTransport and WormholeTlsStream (SNI + ALPN http/1.1 + X.509 verification), client-masked / server-unmasked text and binary framing, fragmented message reassembly, Ping/Pong, Close handshake, and 1008 byte-limit handling.",
      },
      {
        id: "v2-0-0-runtime-sw-and-custom-domain",
        title: "Runtime WebSocket virtualization, Service Worker cookie sync, and v2 versioning",
        body: "Virtualizes global.WebSocket in web/js-runtime.js for Window and Worker contexts with dynamic loading of /ws-client.js, Service Worker wormhole:v2-ws-handshake-init lookup for HttpOnly cookies and TLS config in web/frame/sw.js, 101 Set-Cookie synchronization via wormhole:v2-cookie-set, WormholeWebSocket exposure in web/frame/frame.js, /ws-client.js custom-domain allowlisting in server/src/http/main.cpp, and unified v2.0.0 reporting across /status, OpenAPI, llms.txt, CLI, and docs.",
      },
    ],
  },
  {
    version: "1.12.1",
    date: "2026-12-06",
    displayDate: "6 December 2026",
    summary:
      "Updated the homepage, Quickstart, AI agent prompts, and machine-readable Markdown/llms endpoints to reflect v2 browser-side TLS & JS rewriting, Operator Trial, and x402 pricing, and enabled Caddy on-demand TLS with --trust-proxy on the hosted API server.",
    notes: [
      {
        id: "v1-12-1-homepage-and-docs-v2-pricing",
        title: "Updated homepage, docs, and agent prompts for v2 engine and Operator pricing",
        body: "Replaced stale v1-only and unmounted-topup copy across site/components/hero.tsx, how-tabs.tsx, limits-accordion.tsx, embedder-dashboard.tsx, site/content/docs/ (index, quickstart, agent-prompts), /llms.txt, /agent-instructions.md, and Accept: text/markdown responses with accurate v2 default routing, Operator Trial, and $12 / 200 GB x402 pricing.",
      },
      {
        id: "v1-12-1-hosted-caddy-on-demand-tls",
        title: "Wired Caddy on-demand TLS and --trust-proxy for verified custom subdomains",
        body: "Configured the live GCE API node's /etc/caddy/Caddyfile with on_demand_tls ask http://127.0.0.1:8080/internal/tls-check and forwarded X-Forwarded-Host/Proto headers, and added --trust-proxy 127.0.0.1 to wormhole.service.",
      },
    ],
  },
  {
    version: "1.12.0",
    date: "2026-12-06",
    displayDate: "6 December 2026",
    summary:
      "Wormhole v1.12.0 delivers end-to-end C++20 and WebAssembly performance optimization across the server proxy, SQLite/crypto/rewriter libraries, and the browser v2 engine (web/rewriter-wasm.wasm and web/net-wasm.wasm).",
    notes: [
      {
        id: "v1-12-wasm-rewriter-engine",
        title: "C++20 WebAssembly HTML, CSS, URL, and JS rewriter engine (web/rewriter-wasm.wasm)",
        body: "Compiled a standalone C++20 rewriter module via Emscripten (server/src/wasm_rewriter/, web/rewriter-wasm.wasm, web/rewriter-wasm.js) with single-pass chunked HTML editing, in-WASM charset transcoding, and fast-scan ECMAScript scope rewriting wired into web/rewriter.js, web/js-rewriter.js, web/url.js, and web/frame/sw.js with pure-JS fallbacks.",
      },
      {
        id: "v1-12-wasm-net-and-crypto",
        title: "C++20 WebAssembly X25519/KDF/inflate engine and v2 networking optimizations (web/net-wasm.wasm)",
        body: "Compiled a standalone C++20 networking/crypto module (server/src/wasm_net/, web/net-wasm.wasm, web/net-wasm.js) providing 10-limb Ref10 X25519, SHA-256/384, HMAC/HKDF/TLS 1.2 PRF, and LUT-accelerated RFC 1951/1952 inflate, paired with HTTP/1.1 keep-alive pooling, TLS 1.3 PSK resumption, cached X.509 trust-anchor indexing, and domain-bucketed cookie jars.",
      },
      {
        id: "v1-12-cpp-server-and-libs",
        title: "C++20 server pooling, LUT inflate/HPACK, SIMD-style tunnel masking, and SQLite statement caching",
        body: "Upgraded server/src/http and C++ libraries to -O3/-flto, added upstream HTTP/1.1 keep-alive connection pooling, OAuth SSL_CTX caching, shared immutable static asset caching, short-TTL custom-domain and DNS caches, LUT Huffman inflate & HPACK, 64-bit WebSocket unmasking, single-pass HTML/URL/CSS rewriting, stack-only guard IP parsing, cached SQLite statements, and precomputed secp256k1/unrolled Keccak-f1600.",
      },
    ],
  },
  {
    version: "1.11.0",
    date: "2026-12-06",
    displayDate: "6 December 2026",
    summary:
      "Wormhole v1.11.0 ships v2 browser-side JavaScript rewriting (web/js-rewriter.js), synchronous runtime API virtualization (web/js-runtime.js, web/runtime-bundle.js), and HTML/Service Worker/custom-domain wiring (web/rewriter.js, web/frame/sw.js, server/src/http/main.cpp) for browser feature-parity.",
    notes: [
      {
        id: "v1-11-browser-js-rewriter",
        title: "Zero-dependency ECMAScript tokenizer, parser, and rewriter (web/js-rewriter.js)",
        body: "Added web/js-rewriter.js (rewriteJs, rewriteImportMap) to tokenize and rewrite ES module static/dynamic imports, import.meta.url/resolve, direct eval(), scope-safe location reads/assignments/destructuring, top/parent frame isolation, inline event handlers, and <script type=\"importmap\"> entries without third-party or Scramjet code.",
      },
      {
        id: "v1-11-browser-runtime-virtualization",
        title: "Browser runtime virtualization and classic script bundling (web/js-runtime.js, web/runtime-bundle.js)",
        body: "Added web/js-runtime.js (WormholeLocation, createWormholeRuntime, installWormholeRuntime) virtualizing window.location, synchronous document.cookie (with SW cookie-jar sync), document metadata, fetch/Response.url, XHR, sendBeacon, EventSource, Worker/SharedWorker/importScripts, guarded navigator.serviceWorker.register, window.open, history.pushState/replaceState, postMessage, Function/eval/timers, DOM URL/HTML setters, SRI stripping, and target-origin-scoped Storage, linked synchronously for /frame/v2-runtime.js via buildClassicRuntimeBundle in web/runtime-bundle.js.",
      },
      {
        id: "v1-11-html-sw-and-custom-domain-wiring",
        title: "HTML script/SRI/CSP filtering, Service Worker runtime wiring, and custom-domain allowlist",
        body: "Updated web/rewriter.js to filter <script> rewriting to JS/module types (preserving JSON scripts and rewriting import maps), strip integrity attributes, neutralize meta CSP tags, rewrite on*/javascript: handlers, and inject bootstrapHtml; updated web/frame/sw.js to enable rewriteJs by default, serve/cache /frame/v2-runtime.js, bootstrap Workers, and handle wormhole:v2-cookie-set sync; allowlisted /js-rewriter.js, /js-runtime.js, and /runtime-bundle.js on verified custom domains in server/src/http/main.cpp.",
      },
    ],
  },
  {
    version: "1.10.0",
    date: "2026-12-06",
    displayDate: "6 December 2026",
    summary:
      "Wormhole v1.10.0 enforces the once-per-account Operator Trial allowance (10-minute duration or 40 MB byte cap, whichever comes first, with v1 audio/video media blocking) across SQLite WAL, PostgreSQL, proxy/tunnel gating, /dashboard/session, POST /dashboard/trial, and both dashboard UIs.",
    notes: [
      {
        id: "v1-10-trial-store-and-enforcement",
        title: "Once-per-account Operator Trial state and time/byte/media enforcement",
        body: "Added persistent trial tracking (trial_started_ns, trial_remaining_bytes, trial_ended) to embedders in server/src/store/ (SQLite WAL and PostgreSQL), atomic trial byte debits and x402 settlement handoff, meter::evaluate_trial, and proxy/tunnel enforcement of trialDurationSeconds (default 600s), trialBytes (default 40 MB), and v1 audio/* + video/* blocking when trialMediaBlocked is enabled (--trial-media-blocked / --no-trial-media-blocked), while preserving saved admin, unlimited, and paid balance exemptions.",
      },
      {
        id: "v1-10-trial-dashboard-and-session",
        title: "Trial activation endpoint (POST /dashboard/trial) and dashboard status",
        body: "Exposed embedder.trial eligibility, active remaining time/bytes, and expired/exhausted status in GET /dashboard/session, added CSRF- and Origin-protected POST /dashboard/trial (with HTML form fallback), and wired trial status and activation controls into both the Next.js /dashboard and self-hosted /dashboard/ UIs.",
      },
    ],
  },
  {
    version: "1.9.0",
    date: "2026-12-06",
    displayDate: "6 December 2026",
    summary:
      "Wormhole v1.9.0 ships the v2 browser-side HTML/CSS/URL rewriter (web/rewriter.js) and Service Worker navigation runtime (web/frame/sw.js), wiring ?transport=v2 end-to-end through browser TLS, HTTP/1.1, and cookie storage over /t/<token>/... while keeping v1 /p/* and <WormholeFrame sessionUrl> unchanged.",
    notes: [
      {
        id: "v1-9-browser-rewriter",
        title: "Browser-side HTML/CSS/URL rewriter with script instrumentation seam",
        body: "Added web/rewriter.js and v2 proxy URL helpers in web/url.js (/frame/v2/<token>/... and /frame/v2/<token>/e/<base64url>), mirroring Wormhole's v1 URL resolution, HTML attribute/srcset/base/meta-refresh/inline-style rewriting, CSS url()/@import rewriting, and UTF-8/Windows-1252/UTF-16 charset handling in zero-dependency browser ESM while leaving script text unchanged behind a clean rewriteScript seam.",
      },
      {
        id: "v1-9-service-worker-and-frame-v2-wiring",
        title: "Service Worker proxy runtime and ?transport=v2 frame navigation",
        body: "Added web/frame/sw.js (createV2Runtime + Service Worker fetch/message handlers) and wired ?transport=v2 in web/frame/frame.js so navigations, subresources, form submissions, and 3xx redirects route through the Service Worker -> WormholeHttpClient -> WormholeTlsStream / WormholeCookieJar -> WormholeTransport (/t/<token>/...), falling back cleanly to v1 /p/* when transport=v1 and allowlisting /rewriter.js and /frame/sw.js on verified custom domains in server/src/http/main.cpp.",
      },
    ],
  },
  {
    version: "1.8.0",
    date: "2026-12-06",
    displayDate: "6 December 2026",
    summary:
      "Wormhole v1.8.0 ships the v2 browser-side TLS 1.2/1.3 client, X.509 certificate verifier, HTTP/1.1 client, and browser-side RFC 6265 cookie jar built directly on top of WormholeTunnelStream with zero third-party or Node runtime dependencies.",
    notes: [
      {
        id: "v1-8-browser-tls-and-x509",
        title: "Browser-side TLS 1.2/1.3 stream wrapper and X.509v3 certificate verifier",
        body: "Added web/tls.js (WormholeTlsStream, connectTls, pure-JS RFC 7748 X25519 plus WebCrypto P-256/P-384 ECDHE and AES-128/256-GCM for both TLS 1.3 and TLS 1.2, SNI, HelloRetryRequest, KeyUpdate, and downgrade detection) and web/x509.js (ASN.1/DER parser, PEM decoder, RFC 6125/9525 SAN/CN hostname and IP verification, validity/BasicConstraints/KeyUsage checks, and WebCrypto ECDSA/RSA-PSS/RSA-PKCS1/Ed25519 chain verification).",
      },
      {
        id: "v1-8-browser-http-client-and-cookie-jar",
        title: "Browser-side HTTP/1.1 client and RFC 6265 cookie jar over WormholeTunnelStream",
        body: "Added web/http-client.js (WormholeHttpClient supporting both http:// plain TCP tunnels and https:// TLS tunnels, Content-Length, Transfer-Encoding: chunked, gzip/deflate decompression, 301/302/303/307/308 redirects, and clean stream teardown with WormholeByteLimitError on WebSocket 1008 byte-limit closes) and web/cookie-jar.js (WormholeCookieJar matching Domain, Path, Expires/Max-Age, Secure, __Secure-/__Host- prefixes, and HttpOnly so v2 target cookies stay strictly in the visitor's browser).",
      },
      {
        id: "v1-8-frame-wiring-and-custom-domain-allowlist",
        title: "Iframe shell v2 client wiring and custom-domain static allowlist",
        body: "Exposed window.wormholeCookieJar and window.wormholeHttpClient alongside window.wormholeTransport in web/frame/frame.js and allowlisted /x509.js, /tls.js, /cookie-jar.js, and /http-client.js on verified custom domains in server/src/http/main.cpp while keeping <WormholeFrame sessionUrl> and v1 /p/* completely unchanged.",
      },
    ],
  },
  {
    version: "1.7.0",
    date: "2026-12-06",
    displayDate: "6 December 2026",
    summary:
      "Wormhole v1.7.0 ships the v2 encrypted byte tunnel transport layer (/t/<token>/<host:port> and /t/<token>/e/<base64url> over RFC 6455 binary WebSockets), browser-side tunnel client bridge (web/tunnel.js), and faster incremental C++ deploy builds.",
    notes: [
      {
        id: "v1-7-encrypted-byte-tunnel-server",
        title: "C++ v2 encrypted byte tunnel transport with pinned SSRF guard, egress dialing, and live metering",
        body: "Added raw host:port SSRF validation with IP pinning (guard::check_host_port_with_addresses), socket-free RFC 6455 WebSocket upgrade/frame codecs (server/src/proxy/tunnel.*), tunnel authorization and live bidirectional byte metering on proxy::Service, raw TCP egress dialing (dial_tunnel_upstream reusing Milestone 3 local IP/subnet and SOCKS5/CONNECT peers), and non-blocking bidirectional ciphertext relaying (server/src/http/tunnel_http.*) at /t/<token>/<host:port> and /t/<token>/e/<base64url> without terminating target TLS or reading headers, cookies, or bodies. Depleted balances close cleanly with WebSocket Close 1008 and block subsequent tunnels with HTTP 403.",
      },
      {
        id: "v1-7-browser-tunnel-client-seam",
        title: "Browser-side tunnel client transport seam behind <WormholeFrame sessionUrl>",
        body: "Added web/tunnel.js (WormholeTunnelStream, WormholeTransport, and postMessage bridge attachTunnelBridge), buildTunnelUrl / normalizeTunnelTarget in web/url.js, tunnelUrl on POST /v1/sessions responses, and live-session transport initialization in web/frame/frame.js while keeping <WormholeFrame sessionUrl> unchanged and v1 HTTP fetch/rewrite mode working cleanly alongside v2.",
      },
      {
        id: "v1-7-deploy-reliability-and-incremental-builds",
        title: "Incremental C++ deploy builds and resilient deploy locking",
        body: "Replaced the Makefile prerequisite on every .o target with a .cxxflags stamp file in server/src/http/Makefile so adding source files or tests no longer triggers a full 9-minute single-vCPU rebuild on deploy hosts, and updated scripts/deploy.sh to wait up to 900s with explicit lock diagnostics and LF line endings.",
      },
    ],
  },
  {
    version: "1.6.0",
    date: "2026-12-05",
    displayDate: "5 December 2026",
    summary:
      "Wormhole v1.6.0 ships C++ x402 v2 top-ups (Milestone 4) at POST /v1/topup with real EIP-712 + secp256k1 verification, a persistent SQLite/PostgreSQL single-use nonce store, strict verify -> credit -> settle with atomic rollback, remote facilitator support, and dashboard top-up controls with a local dev signer.",
    notes: [
      {
        id: "v1-6-x402-codec-crypto-and-nonces",
        title: "Socket-free x402 v2 codec, real EIP-712 + secp256k1 verification, and persistent nonce store",
        body: "Added server/src/x402/ implementing base64 JSON codecs for PAYMENT-REQUIRED, PAYMENT-SIGNATURE, and PAYMENT-RESPONSE, pure C++20 Keccak-256 + EIP-712 TransferWithAuthorization (ERC-3009) digest calculation, OpenSSL secp256k1 ecrecover signature verification (with EIP-2 low-S enforcement), and a persistent single-use x402_nonces table in server/src/store/ (SQLite WAL + PostgreSQL) blocking replayed nonces across restarts.",
      },
      {
        id: "v1-6-topup-route-facilitator-and-billing",
        title: "Mounted POST /v1/topup, verify -> credit -> settle ordering, and v2 billing config",
        body: "Mounted POST /v1/topup (and CORS OPTIONS exposing PAYMENT-REQUIRED / PAYMENT-RESPONSE) supporting both Bearer API secret and cookie + X-CSRF-Token dashboard auth, in-process dev facilitator (default eip155:84532) and remote HTTP/HTTPS facilitator (--x402-facilitator-url / WORMHOLE_X402_FACILITATOR_URL), strict verify -> credit (amount * bytesPerUnit) -> settle ordering with atomic credit rollback on settle failure, and Operator ($12 / 200 GB), Overage ($0.03 / GB), and Trial (10 min / 40 MB) billing config via CLI, env, and JSON.",
      },
      {
        id: "v1-6-dashboard-topup-and-dev-signer",
        title: "Dashboard top-up UI, shared handshake helper, and zero-dependency dev signer",
        body: "Added the shared x402 top-up handshake helper and pure-JS secp256k1 dev signer + browser wallet signer (web/dashboard/topup.js, web/dashboard/topup.mjs, site/lib/x402.ts), wired into both the Next.js /dashboard and self-hosted /dashboard/ screens while keeping web/embed and <WormholeFrame> completely isolated from payment code.",
      },
    ],
  },
  {
    version: "1.5.0",
    date: "2026-12-05",
    displayDate: "5 December 2026",
    summary:
      "Wormhole v1.5.0 ships outbound egress IP rotation (Milestone 3), reproducible JSON config (--config), multi-protocol SOCKS5/HTTPS egress peers, and a browser-aligned TLS 1.3 + HTTP/2 + gzip/deflate C++ upstream client.",
    notes: [
      {
        id: "v1-5-egress-pool-and-json-config",
        title: "JSON config (--config), multi-protocol egress pools, and hot-reload",
        body: "Added --config <file.json> (wormhole.example.json), --egress-ip (IPv4, IPv6, routed IPv6 CIDRs), --egress-peer (http://, https://, socks5://, socks5h:// with auth), --egress-peer-file (mtime + SIGHUP hot-reload), in-process C++20 egress.peerFeed sync + probing, per-host/sticky/per-request policies, and host-scoped 429 cooldown failover.",
      },
      {
        id: "v1-5-browser-tls-h2-and-compression",
        title: "Browser-aligned TLS, native HTTP/2 + HPACK, gzip/deflate, and header alignment",
        body: "Added a browser-aligned OpenSSL TLS 1.2/1.3 cipher/curve/sigalg/OCSP profile with per-origin TLS session resumption caching, ALPN h2 negotiation backed by a zero-dependency C++20 RFC 9113/7541 HTTP/2 + HPACK client, C++20 RFC 1951/1952 gzip/deflate decompression (while billing compressed upstream wire bytes), and safe browser header forwarding (Sec-CH-UA*, Sec-Fetch-*, Upgrade-Insecure-Requests, unwrapped target Referer) with SSRF IP pinning unchanged.",
      },
    ],
  },
  {
    version: "1.4.0",
    date: "2026-12-05",
    displayDate: "5 December 2026",
    summary:
      "Wormhole v1.4.0 ships custom-domain serving (Milestone 2): zero-code same-domain path rewrites with neutral prefixes and base64url-encoded target segments, verified dedicated subdomains with DNS TXT / HTTP challenge checks, strict session-to-host isolation, and an internal Caddy on-demand TLS check endpoint.",
    notes: [
      {
        id: "v1-4-custom-domain-model-and-verify",
        title: "Per-embedder custom proxy base & domain verification",
        body: "Added custom proxy base fields (path_rewrite vs. subdomain mode, hostname, optional neutral path prefix, encoded-target toggle, verification token, and verified status) to the SQLite/PostgreSQL embedders table, backed by POST /dashboard/domain and POST /dashboard/domain/verify (DNS TXT _wormhole-verify.<host> and HTTP /.well-known/wormhole-verify.txt) and surfaced in both the main-site /dashboard UI (with explicit path-rewrite trade-off warnings) and self-hosted /dashboard/.",
      },
      {
        id: "v1-4-encoded-targets-and-prefix-routing",
        title: "Neutral path prefixes and base64url-encoded target segments",
        body: "Extended the HTML/CSS rewriter, redirect Location handler, POST /v1/sessions iframeUrl, and web/frame/ shell to emit URLs under each embedder's verified proxy base (handling both prefix-stripped and prefix-preserving reverse proxies) and to support unpadded base64url encoded target segments (/p/<token>/e/<base64url>[#fragment]) so target hostnames do not have to appear in cleartext while keeping <WormholeFrame sessionUrl> unchanged.",
      },
      {
        id: "v1-4-host-isolation-and-tls-check",
        title: "Strict host enforcement, primary-origin dashboard isolation, and Caddy TLS check",
        body: "Validated incoming Host / trusted X-Forwarded-Host against the session embedder on /p/* and /frame/* to block cross-embedder spoofing, restricted custom domains strictly to the iframe shell and proxy routes (blocking /dashboard*, /admin*, /auth/*, and /v1/* with HTTP 403), kept incoming Cookie and Authorization headers stripped before every upstream fetch, and added loopback-gated GET /internal/tls-check?domain=<host> for self-hosted Caddy on-demand TLS.",
      },
    ],
  },
  {
    version: "1.3.2",
    date: "2026-12-05",
    displayDate: "5 December 2026",
    summary:
      "Wormhole v1.3.2 improves search and AI agent readiness with Schema.org JSON-LD on the homepage, dedicated /cli and /sdk tool pages, the official @internetbowser/wormhole-cli package, explicit when-to-use guidance in /llms.txt and /agent-instructions.md, and product-qualified docs titles and GitHub links.",
    notes: [
      {
        id: "v1-3-2-structured-data-and-brand-discovery",
        title: "Homepage JSON-LD structured data, keywords, and GitHub links",
        body: "Added Schema.org SoftwareApplication and WebAPI JSON-LD scripts, explicit meta keywords, canonical/OpenGraph metadata, product-qualified title and H1 copy, and visible GitHub organization/repository links (https://github.com/InternetBowser670) on the homepage.",
      },
      {
        id: "v1-3-2-cli-and-tool-pages",
        title: "Official Wormhole CLI and dedicated /cli, /sdk, and /docs/api titles",
        body: "Added the zero-dependency @internetbowser/wormhole-cli package in cli/ (status, users create, sessions create, proxy-url, and lb commands), published dedicated /cli and /sdk pages with Markdown negotiation and sitemap entries, and qualified /docs and /docs/api titles and H1 headings with both Wormhole and API.",
      },
      {
        id: "v1-3-2-agent-when-to-use",
        title: "When-to-use agent guidance in /llms.txt and /agent-instructions.md",
        body: "Added an explicit When to Use Wormhole section (best-fit iframe proxy jobs, v1 non-goals, and exact calling steps) to /llms.txt, /llms-full.txt, homepage Markdown, and a dedicated /agent-instructions.md endpoint.",
      },
    ],
  },
  {
    version: "1.3.1",
    date: "2026-12-05",
    displayDate: "5 December 2026",
    summary:
      "Wormhole v1.3.1 switches the /demo browser search default from DuckDuckGo HTML to standard DuckDuckGo.",
    notes: [
      {
        id: "v1-3-1-ddg-default",
        title: "Default /demo search to DuckDuckGo instead of DuckDuckGo HTML",
        body: "Updated the /demo omnibox and start-screen DuckDuckGo search builder in site/lib/demo.ts to use https://duckduckgo.com/?q=... instead of https://html.duckduckgo.com/html/?q=..., and updated navigated-URL search detection to recognize both DuckDuckGo endpoints.",
      },
    ],
  },
  {
    version: "1.3.0",
    date: "2026-12-05",
    displayDate: "5 December 2026",
    summary:
      "Wormhole v1.3.0 completes the v1.x load-balancing milestone with --trust-proxy forwarded-header handling, a shared SQLite WAL / PostgreSQL cookie jar, and stateless round-robin load balancer configs.",
    notes: [
      {
        id: "v1-3-trust-proxy",
        title: "Trusted forwarded headers (--trust-proxy)",
        body: "Added the repeatable --trust-proxy CLI option accepting IPv4 and IPv6 addresses and CIDRs. X-Forwarded-For, X-Forwarded-Proto, and X-Forwarded-Host are honored only when the direct socket peer matches --trust-proxy and are stripped from untrusted peers, driving right-to-left client IP resolution, per-request public origin derivation, OAuth redirect/cookie flags, and CORS/Origin validation.",
      },
      {
        id: "v1-3-shared-cookie-jar-wal",
        title: "Shared cookie jar in SQLite WAL and PostgreSQL",
        body: "Moved the per-user, per-site cookie jar out of per-process local *.jar files into the shared cookies table in server/src/store/ for both SQLite (configured with WAL mode, a 5000 ms busy timeout, and atomic BEGIN IMMEDIATE transactions) and PostgreSQL while preserving Domain, Path, Expires, Max-Age, Secure, and expired-cookie cleanup on read.",
      },
      {
        id: "v1-3-lb-routing",
        title: "Updated load balancer routing in scripts/lb/",
        body: "Updated scripts/lb/Caddyfile, scripts/lb/oci-lb.sh, and scripts/lb/add-backend.sh so shared-store clusters default to stateless round_robin (with optional session-affinity routing for local in-flight/RPM caps) and configure --trust-proxy for the load balancer subnet.",
      },
    ],
  },
  {
    version: "1.2.2",
    date: "2026-12-05",
    displayDate: "5 December 2026",
    summary:
      "Wormhole v1.2.2 improves agent readiness across the website and HTTP API: OpenAPI 3.1 spec and RFC 9727 API catalog, structured JSON error responses with codes and hints, Accept: text/markdown negotiation with Vary: Accept and Markdown 404s, and full JS-free SSR content on /dashboard and /demo.",
    notes: [
      {
        id: "v1-2-2-openapi-and-catalog",
        title: "OpenAPI 3.1 spec, RFC 9727 API catalog, and sitemap",
        body: "Published /openapi.json, /.well-known/api-catalog, /api, /sitemap.xml, and /robots.txt on the main site, linked them from /llms.txt, /llms-full.txt, and homepage Link headers, and derived the OpenAPI version automatically from site/lib/release.ts.",
      },
      {
        id: "v1-2-2-structured-json-errors",
        title: "Structured JSON error responses with codes and hints",
        body: "Upgraded C++ /v1/* and /status error responses alongside Next.js /api/* and /v1/* handlers to return structured JSON payloads containing error, code, message, hint, status, and docs while keeping existing error strings backward-compatible.",
      },
      {
        id: "v1-2-2-markdown-negotiation-and-404",
        title: "Markdown content negotiation and agent-friendly 404s",
        body: "Added RFC 9110 Accept: text/markdown negotiation via Next.js proxy.ts across /, /docs/*, /dashboard, /demo, /status, /changelog, and unknown paths (returning HTTP 404 with Content-Type: text/markdown, Vary: Accept, and links to /docs, /llms.txt, /openapi.json, and /sitemap.xml) while continuing to serve HTML with Vary: Accept for browsers.",
      },
      {
        id: "v1-2-2-ssr-inner-pages",
        title: "Full JS-free SSR content on /dashboard and /demo",
        body: "Rendered the embedder sign-in card, v1 integration workflow overview, built-in fixture demo, and free-tier specification grid directly in initial SSR HTML on /dashboard and /demo so crawlers and agents without JavaScript receive complete page content.",
      },
    ],
  },
  {
    version: "1.2.1",
    date: "2026-12-05",
    displayDate: "5 December 2026",
    summary:
      "Fixed free-tier browser demo tab history traces, history.replaceState/pushState URL handling, and Back/Forward navigation skipping.",
    notes: [
      {
        id: "v1-2-1-demo-bridge-history",
        title: "Proxied history.replaceState and history.pushState in the demo bridge",
        body: "Wrapped history.replaceState and history.pushState in the injected free-demo bridge script so client-side canonical redirects (such as Wikipedia's Web_proxy redirect to Proxy_server#Web_proxy_servers) keep window.location under /p/<token>/, report the true canonical URL with explicit navigation modes and per-document IDs, and avoid mangled URLs or outer browser history pollution.",
      },
      {
        id: "v1-2-1-demo-back-forward",
        title: "Reliable Back/Forward tab traces without skipped sites",
        body: "Extracted the /demo tab history state machine into pure transitions in site/lib/demo.ts, recorded pending link/form navigations immediately on wormhole:loading (so Back does not skip the previous page on 413/403/502 error pages or mid-load), prevented iframe onLoad and lifecycle updates from truncating forward history, and added unit and live-server E2E tests.",
      },
    ],
  },
  {
    version: "1.2.0",
    date: "2026-12-03",
    displayDate: "3 December 2026",
    summary:
      "Wormhole v1.2.0 adds a hosted PostgreSQL ledger shared across servers, the wormhole-lb npm CLI to hook up new VMs, and per-VM health tracking on /status.",
    notes: [
      {
        id: "v1-2-postgres-store",
        title: "Hosted PostgreSQL ledger",
        body: "Pass --db postgres://... or set WORMHOLE_DB_URL to share embedders, admins, users, balances, browse and dashboard sessions, OAuth state, and free-demo quotas across servers. Byte debits lock the user and embedder rows so concurrent hosts add up exactly. SQLite files still work unchanged.",
      },
      {
        id: "v1-2-wormhole-lb-cli",
        title: "wormhole-lb npm CLI & scripts/lb/add-backend.sh",
        body: "Install scripts/lb or run npm run vm:add to provision a fresh Ubuntu/Debian VM over SSH, wire it to WORMHOLE_DB_URL, and automatically register it with Caddy or Oracle Cloud Load Balancer.",
      },
      {
        id: "v1-2-multi-vm-status",
        title: "Per-VM online/offline tracking on /status",
        body: "The /status page now shows a Backend VMs list probing every node configured in WORMHOLE_BACKENDS (defaulting to the primary API origin) with online, draining, degraded, and offline states, version, and latency.",
      },
    ],
  },
  {
    version: "1.1.0",
    date: "2026-12-03",
    displayDate: "3 December 2026",
    summary:
      "Wormhole v1.1.0 starts the load-balancing milestone: /status now reports draining, the server shuts down gracefully, and reference Caddy and Oracle Always Free load balancer configs ship.",
    notes: [
      {
        id: "v1-1-graceful-drain",
        title: "Graceful drain on SIGTERM",
        body: "On SIGTERM or SIGINT, GET and HEAD /status return 503 with a draining body so a load balancer pulls the instance, while in-flight requests finish. The process exits when idle or after --drain-seconds (default 10).",
      },
      {
        id: "v1-1-lb-configs",
        title: "Reference load balancer configs",
        body: "scripts/lb/Caddyfile and scripts/lb/oci-lb.sh front multiple backends with /status health checks. Backends run active/standby until shared multi-host storage and --trust-proxy ship.",
      },
    ],
  },
  {
    version: "1.0.0",
    date: "2026-12-03",
    displayDate: "3 December 2026",
    summary:
      "Wormhole v1.0.0 release: isolated --demo fixture caps from /v1/sessions, pinned guard-validated IPs to block DNS rebinding, made cookie jar persistence atomic, pruned expired SQLite rows, and aligned docs and CI.",
    notes: [
      {
        id: "v1-demo-cap-isolation",
        title: "Scoped --demo limits away from /v1/sessions",
        body: "Restricted the --demo 256 KiB response cap and 1 in-flight limit strictly to the anonymous demo fixture token while giving minted /v1/sessions tokens the default 2 MiB response cap and 16 concurrent fetches per session.",
      },
      {
        id: "ssrf-pinned-ip-dialing",
        title: "DNS rebinding protection via pinned guard IPs",
        body: "Returned validated canonical IP addresses from the SSRF address guard directly to the upstream HTTP/HTTPS dialer so outbound connections never re-resolve hostnames after checking.",
      },
      {
        id: "atomic-jar-and-sqlite-pruning",
        title: "Atomic cookie jar persistence and expired SQLite row pruning",
        body: "Snapshotted the cookie jar under lock and wrote updates via a temporary file plus atomic rename, added expiry indexes, and pruned expired sessions, OAuth states, and dashboard sessions on insert.",
      },
      {
        id: "v1-hygiene-and-ci",
        title: "v1.0.0 documentation, User-Agent sync, and CI coverage",
        body: "Synced the fallback upstream User-Agent with the single-source server version, removed pre-1.0 notices and the unpublished @wormhole/embed import from docs, and added Next.js site lint, typecheck, and build checks to GitHub Actions.",
      },
    ],
  },
  {
    version: "0.4.2",
    date: "2026-12-03",
    displayDate: "3 December 2026",
    summary:
      "Derived website, docs, and C++ server versions from a single source of truth, fixed docs code-block corners, sticky sidebars, and agent prompt rendering, and promoted one-shot AI agent setup.",
    notes: [
      {
        id: "single-source-version-sync",
        title: "Single-source-of-truth version across site, docs, and C++ server",
        body: "Derived VERSION directly from the top entry of releases in site/lib/release.ts, interpolated {{VERSION}} across all Markdown docs and /llms*.txt endpoints automatically, and generated the C++ server version header directly from site/lib/release.ts at build time so the website, docs, and GET /status cannot drift.",
      },
      {
        id: "docs-layout-and-prompt-fixes",
        title: "Fixed docs sticky sidebars, code-block corners, TOC escaping, and agent prompt rendering",
        body: "Changed the docs grid to align-items: stretch so left navigation and right table-of-contents sidebars stay sticky while scrolling, removed inherited inner borders and border-radius from framed Shiki code blocks and prompt bodies in docs.css, decoded hex/decimal HTML entities when extracting right-rail TOC headings, and replaced inline multi-line HTML injection in the docs directive parser with post-render placeholder substitution so blank lines inside :::prompt blocks no longer break out into malformed lists or double-escaped entities.",
      },
      {
        id: "agentic-setup-first",
        title: "First-class AI agent setup across docs, dashboard, and homepage",
        body: "Promoted AI Agent Setup & Prompts to the top of Getting Started with a universal auto-detect prompt right on /docs, added a one-click Copy AI agent prompt action in /dashboard and /llms-full.txt quick-copy in the docs sidebar, and linked agentic setup directly from the homepage Embed section.",
      },
    ],
  },
  {
    version: "0.4.1",
    date: "2026-12-03",
    displayDate: "3 December 2026",
    summary:
      "Added a full Markdown + Shiki documentation system at /docs with an early-adopter setup guide, multi-framework code examples, copyable AI agent prompts, instant search, and /llms.txt + /llms-full.txt endpoints.",
    notes: [
      {
        id: "full-docs-system-and-agent-prompts",
        title: "Full documentation system, code examples, and AI agent prompts",
        body: "Added a Markdown + Shiki documentation system at /docs with an early-adopter setup guide, multi-framework code examples (Next.js, Express, Python FastAPI, Go, Vanilla JS, cURL), one-click-copyable AI agent prompts, instant Cmd/Ctrl+K search, API & self-hosting references, and machine-readable /llms.txt and /llms-full.txt endpoints.",
      },
    ],
  },
  {
    version: "0.4.0",
    date: "2026-12-03",
    displayDate: "3 December 2026",
    summary:
      "Core v1 embedder API and controls: POST /v1/users, POST /v1/sessions, hashed embedder API secret rotation, admin embedder-balance editing, per-session in-flight metering, live iframe browse shell, and TypeScript <WormholeFrame> support.",
    notes: [
      {
        id: "v1-users-and-sessions-api",
        title: "End-user and browse-session API (POST /v1/users, POST /v1/sessions)",
        body: "Authenticated embedders can now create end users with a starting byte budget via POST /v1/users and mint hashed 256-bit browse sessions via POST /v1/sessions returning token, expiresAt, and iframeUrl. Minted sessions browse public http/https targets through the SSRF guard, per-user cookie jar, and HTML/CSS rewriter. Payment is still not in v1 and POST /v1/topup remains unmounted.",
      },
      {
        id: "embedder-api-secret-rotation",
        title: "Hashed embedder API secret rotation and end-user summary",
        body: "Signed-in embedders can generate or rotate a Bearer API secret directly from /dashboard (or the self-hosted /dashboard/ view). Secrets are stored SHA-256 hashed in SQLite, shown once on creation, and identified afterward only by a short prefix alongside a live list of the embedder’s own end users.",
      },
      {
        id: "admin-embedder-balance-editing",
        title: "Admin embedder-balance editing and API secret visibility",
        body: "Saved admins can edit each embedder’s byte balance inline via POST /dashboard/balance from /admin and see each embedder’s API secret status without exposing any secret material.",
      },
      {
        id: "per-session-inflight-and-live-frame",
        title: "Per-session in-flight metering, live iframe browse shell, and TypeScript <WormholeFrame>",
        body: "In-flight concurrency caps are now tracked per browse session instead of globally across unrelated sessions. The iframe shell supports both the built-in fixture demo and live address-bar navigation for minted session tokens, paired with TypeScript declarations and <WormholeFrame> TSX support.",
      },
    ],
  },
  {
    version: "0.3.1",
    date: "2026-12-03",
    displayDate: "3 December 2026",
    summary:
      "Fixed search result links leaving the proxy in the Free-Tier Browser Demo and routed middle-clicks and new-tab links into proxy tabs inside /demo.",
    notes: [
      {
        id: "demo-stay-in-proxy-and-middle-click-tabs",
        title: "Keep search results inside the proxy and open middle-clicks in proxy tabs",
        body: "Unwrapped Google /url and DuckDuckGo /l/ click redirects on the C++ server (with full SSRF address-guard checks) and injected a lightweight navigation bridge into free-demo HTML responses paired with sandboxed tab iframes and origin-checked postMessage handling in /demo. Search results with target attributes, JS redirects, or click handlers now stay inside Wormhole, middle-clicking or Ctrl/Cmd-clicking links opens a new proxy tab inside /demo instead of a real browser tab, and in-frame navigations sync back to the omnibox, tab title, and Back/Forward history.",
      },
    ],
  },
  {
    version: "0.3.0",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Added an account-gated Free-Tier Browser Demo for signed-in embedders with Google Search, multiple tabs, an omnibox search/address bar, HTTPS + chunked upstream fetching, and strict server-enforced free-tier limits.",
    notes: [
      {
        id: "embedder-free-tier-demo",
        title: "Account-gated Free-Tier Browser Demo (with admin exemption)",
        body: "Signed-in embedders can launch /demo (linked from /dashboard and /#demo) to browse via DuckDuckGo HTML (default), Google Search, or URLs across up to 3 tabs with an omnibox search/address bar and the same server-side HTML/CSS rewriter, bounded by strict free-tier caps (5 MiB/24h, 60 requests/24h, 15 requests/minute, 512 KiB max response, 2 concurrent fetches, 10-minute session TTL, GET/HEAD only, audio/video/binary blocked, SSRF guard active). Saved admin accounts are exempt from all usage limits (unlimited bytes, requests, rate, response size, concurrency, tabs, methods, and content types, with SSRF guard still active). Signed-out visitors immediately see the original built-in fixture demo directly on /demo as well as /#demo.",
      },
      {
        id: "https-chunked-upstream",
        title: "HTTPS and chunked upstream fetching",
        body: "Upgraded the C++ upstream proxy client to support HTTPS via OpenSSL TLS (SNI + hostname verification + system/distro trust store) and Transfer-Encoding: chunked decoding while enforcing per-response byte caps.",
      },
      {
        id: "reactor-wal-and-fast-deploys",
        title: "Non-blocking reactor, HTTP/1.1 keep-alive, SQLite WAL, and incremental deploy builds",
        body: "Replaced thread-per-connection sockets with a non-blocking epoll/WSAPoll reactor, HTTP/1.1 keep-alive, bounded worker pool, 4096 listen backlog, raised RLIMIT_NOFILE, SIGPIPE protection, shared cached SSL_CTX, SQLite WAL mode with cached prepared statements, lock-free inflight metering, and incremental RAM-aware parallel object builds for faster deployments.",
      },
    ],
  },
  {
    version: "0.2.10",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Removed remaining coming-soon and server-not-started placeholders from the site demo, frame shell, and docs.",
    notes: [
      {
        id: "remove-unstarted-server-copy",
        title: "Remove unstarted server references",
        body: "Removed the Coming soon banner and unstarted-server copy from the fixture demo, v1 limits accordion, static iframe shell, URL helpers, and repository docs so all surfaces reflect the live Wormhole API server.",
      },
    ],
  },
  {
    version: "0.2.9",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Always show Google’s account chooser during OAuth sign-in and keep live admin controls dedicated to /admin with a conditional link for admins.",
    notes: [
      {
        id: "oauth-select-account",
        title: "Always prompt for Google account selection",
        body: "Added prompt=select_account to the Google OAuth authorization redirect so signing into the dashboard always lets the embedder pick which Google account to use.",
      },
      {
        id: "admin-dashboard-separation",
        title: "Dedicated admin dashboard with conditional link",
        body: "Moved live admin controls (admin list, embedder accounts, unlimited embed grants, and end-user remaining bytes) exclusively to /admin. On /dashboard, signed-in admins see a conditional Open admin dashboard button while non-admins see only their own account.",
      },
    ],
  },
  {
    version: "0.2.8",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Moved the live embedder and admin dashboard to the main domain and fixed Google OAuth hanging after account selection.",
    notes: [
      {
        id: "oauth-chunked-reader-fix",
        title: "Fixed Google OAuth callback hang",
        body: "Fixed an infinite loop in the C++ OAuth HTTP reader (Reader::fill returned early when partial chunk bytes were already buffered) that caused token exchange and JWKS fetches against Google’s chunked HTTPS responses to hang after selecting a Google account. Added mutex serialization around auth SQLite writes and Secure attributes on HTTPS session cookies.",
      },
      {
        id: "main-domain-dashboard",
        title: "Live dashboard on the main domain",
        body: "Moved the live embedder and admin dashboard from the API subdomain to the main domain (/dashboard and /admin), backed by credentialed JSON session and admin endpoints on the C++ server with strict origin-checked CORS. Requests to /dashboard/ on the API subdomain and completed Google OAuth callbacks now redirect to the main domain, while single-host self-hosted deployments continue serving /dashboard/ directly.",
      },
    ],
  },
  {
    version: "0.2.7",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Refined the demo UI and built-in fixture CSS, and fixed the address refused error when following the fixture link or normalized proxy URLs.",
    notes: [
      {
        id: "demo-fixture-next-and-css",
        title: "Built-in fixture stylesheet and follow-up page",
        body: "The built-in demo fixture now synthesizes https://fixture.local/page, its follow-up page https://fixture.local/next, and its stylesheet https://fixture.local/style.css in-process so clicking the rewritten next link navigates cleanly instead of returning address refused. Proxy target parsing also restores a reverse-proxy-collapsed scheme slash (https:/ -> https://), and proxy status pages now render with matching light/dark CSS.",
      },
      {
        id: "demo-chrome-polish",
        title: "Framed demo viewport and controls",
        body: "Updated the website demo section, static demo, React demo, and iframe shell with a framed browser bezel, live proxy path and status bar, reload/clear controls, and improved responsive styling.",
      },
    ],
  },
  {
    version: "0.2.6",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Added a live API status page on the website and a /status JSON endpoint on the C++ server.",
    notes: [
      {
        id: "api-status-endpoint",
        title: "API /status endpoint",
        body: "The C++ server now responds to GET and HEAD /status with JSON { ok: true, version } plus Cache-Control: no-store and Access-Control-Allow-Origin: *.",
      },
      {
        id: "site-status-page",
        title: "Website status page",
        body: "Added /status to the Next.js website and navigation to show live API reachability, response time, and reported server version alongside the website version, with a refresh check and graceful fallback for earlier server builds.",
      },
    ],
  },
  {
    version: "0.2.5",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Connected the site demo, embedder dashboard links, and static demos to the deployed Wormhole backend.",
    notes: [
      {
        id: "backend-origin",
        title: "Live backend origin",
        body: "Configured the default backend origin to https://wormhole-api.internetbowser.com in the Next.js site and static web demos so the fixture demo and dashboard Google sign-in target the live C++ server while keeping NEXT_PUBLIC_BACKEND_ORIGIN overridable.",
      },
    ],
  },
  {
    version: "0.2.4",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Refined web design, animated View Transition theme toggle with D hotkey, and restricted admin dashboard visibility.",
    notes: [
      {
        id: "web-design-polish",
        title: "Web design and animated theme toggle",
        body: "Refined the landing layout, framed fixture preview, code card, demo viewport, embedder dashboard, changelog timeline, and static server stylesheets under one warm archival visual system. Replaced the header switch with an icon toggle and D keyboard shortcut using a circular View Transition reveal.",
      },
      {
        id: "admin-access-hiding",
        title: "Hidden admin dashboard",
        body: "Removed public navigation links to the admin dashboard and gated /admin behind an access-required notice for visitors who are not authorized admins. On the live Wormhole server, admin controls continue to render only for accounts listed in the SQLite admins table.",
      },
    ],
  },
  {
    version: "0.2.3",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary: "The embedder dashboard and the admin dashboard are on this site.",
    notes: [
      {
        id: "site-dashboards",
        title: "Dashboards on the site",
        body: "The site shows the embedder dashboard and the admin dashboard. The embedder page is Google sign-in and the stored identity. The admin page lists admins, embedder accounts, and end users, and includes grant, revoke, and remaining-bytes controls. The rows are a fixture. The live ledger stays the SQLite file on the Wormhole server. This site does not write it.",
      },
    ],
  },
  {
    version: "0.2.2",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Admin is a row in the local SQLite file, not a process flag.",
    notes: [
      {
        id: "admin-list",
        title: "Admin list",
        body: "An embedder is an admin only when their Google subject or email is stored in the SQLite admins table. Sign-in does not add someone who is not already listed. When a listed person signs in, their subject is saved on that list too. A saved admin can grant or revoke admin for another saved embedder. That does not insert a missing embedder. There is no admin process flag. A hosted database for more than one server stays later.",
      },
    ],
  },
  {
    version: "0.2.1",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "The admin dashboard lists saved embedders and end users, and can set an end user's remaining bytes.",
    notes: [
      {
        id: "admin-directory",
        title: "Admin directory",
        body: "A configured admin sees every saved embedder and every end user. From that list the admin grants or revokes unlimited embed and sets an end user's remaining bytes. Other signed-in embedders do not see the directory. Creating end users, minting browse sessions, and editing an embedder's balance stay later. Payment is not in this release.",
      },
    ],
  },
  {
    version: "0.2.0",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Embedders sign in to the dashboard with Google; an admin can grant unlimited embed; the visitor byte cap still applies.",
    notes: [
      {
        id: "dashboard",
        title: "Dashboard",
        body: "Embedders sign in to the dashboard with Google. A successful sign-in stores the Google subject, the email, and the display name when Google sends one. Signing in again updates that embedder instead of adding a second one. Visitors are not accounts and do not get a Wormhole password. Google sign-in inside a proxied page stays later.",
      },
      {
        id: "unlimited",
        title: "Unlimited embed",
        body: "A configured admin can grant or revoke unlimited embed for a chosen embedder. Unlimited skips only the embedder's balance check before a fetch. A visitor whose remaining bytes are 0 is still refused, including when the embedder is unlimited. Usage counters stay. Payment is not in this release.",
      },
    ],
  },
  {
    version: "0.1.0",
    date: "2026-12-02",
    displayDate: "2 December 2026",
    summary:
      "Rewriter, meter, jar, guard, static demo, React demo, and the listening proxy. Demo limits, and no payment.",
    notes: [
      {
        id: "rewriter",
        title: "Rewriter",
        body: "Rewrites documents and stylesheets: URL attributes, base, meta refresh, CSS url() and @import, and redirect Location. Script source is left unchanged, so a page that builds URLs in JavaScript leaves the proxy.",
      },
      {
        id: "meter",
        title: "Meter",
        body: "Counts the upstream request body plus the upstream response body. The next fetch stops when either budget is 0.",
      },
      {
        id: "jar",
        title: "Jar",
        body: "Cookies stay in a server-side jar per end user and target site. The visitor’s browser does not receive the target site’s cookies.",
      },
      {
        id: "guard",
        title: "Guard",
        body: "Refuses targets that are not http or https, and refuses loopback, link-local, and private addresses. The demo is stricter: it is not an open proxy and only opens https://fixture.local/page.",
      },
      {
        id: "demos",
        title: "Static demo and React demo",
        body: "A static page and a React page both mount the same frame. The React call is WormholeFrame with sessionUrl and title. Neither demo takes payment.",
      },
      {
        id: "proxy",
        title: "Listening proxy",
        body: "The C++ server can listen as the proxy with demo limits. Payment is not in this release. x402, a dashboard, and email login are not in this binary.",
      },
    ],
  },
];

export const VERSION: string = releases[0].version;

export const EMBED_SNIPPET =
  '<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />';
