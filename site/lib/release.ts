export const VERSION = "0.1.0";

export const EMBED_SNIPPET =
  '<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />';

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
