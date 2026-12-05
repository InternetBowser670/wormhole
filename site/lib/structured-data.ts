import { SITE_ORIGIN } from "@/lib/api-error";
import { DEFAULT_BACKEND_ORIGIN } from "@/lib/dashboard";
import { VERSION } from "@/lib/release";

export const GITHUB_ORG_URL = "https://github.com/InternetBowser670";
export const GITHUB_REPO_URL = "https://github.com/InternetBowser670/wormhole";
export const ORG_HOMEPAGE_URL = "https://internetbowser.com";

export const HOMEPAGE_KEYWORDS = [
  "hosted web proxy",
  "iframe web proxy",
  "web proxy API",
  "HTML CSS rewriting proxy",
  "Wormhole web proxy",
  "Wormhole CLI",
  "WormholeFrame",
] as const;

const PUBLISHER_ORG = {
  "@type": "Organization",
  name: "InternetBowser",
  url: ORG_HOMEPAGE_URL,
  sameAs: [GITHUB_ORG_URL, GITHUB_REPO_URL],
};

export function buildSoftwareApplicationJsonLd() {
  return {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: "Wormhole",
    alternateName: "Wormhole Hosted Web Proxy",
    applicationCategory: "DeveloperApplication",
    applicationSubCategory: "Hosted Web Proxy API",
    operatingSystem: "Linux, Web",
    softwareVersion: VERSION,
    url: SITE_ORIGIN,
    description:
      "Wormhole is a hosted C++20 web proxy and iframe embedding API. Embedders create end users (POST /v1/users), mint short-lived browse sessions (POST /v1/sessions), and render rewritten http or https pages inside an isolated <WormholeFrame> iframe.",
    keywords: HOMEPAGE_KEYWORDS.join(", "),
    featureList: [
      "Server-side HTML and CSS URL rewriting for iframe embedding",
      "SSRF address guard with pinned public IP dialing",
      "Per-user, per-site server-side cookie jar",
      "Atomic SQLite WAL and PostgreSQL byte metering",
      "React <WormholeFrame> iframe embed SDK",
      "Official Wormhole CLI for user, session, and cluster automation",
    ],
    offers: {
      "@type": "Offer",
      name: "Wormhole v1 Hosted Proxy & Self-Hosted Binary",
      price: "0",
      priceCurrency: "USD",
      availability: "https://schema.org/InStock",
      url: `${SITE_ORIGIN}/docs`,
    },
    author: PUBLISHER_ORG,
    publisher: PUBLISHER_ORG,
    sameAs: [GITHUB_REPO_URL, GITHUB_ORG_URL, ORG_HOMEPAGE_URL],
    codeRepository: GITHUB_REPO_URL,
    license: `${GITHUB_REPO_URL}/blob/HEAD/LICENSE`,
    documentation: `${SITE_ORIGIN}/docs`,
    softwareHelp: {
      "@type": "WebPage",
      name: "Wormhole HTTP API Reference",
      url: `${SITE_ORIGIN}/docs/api`,
    },
  };
}

export function buildWebApiJsonLd() {
  return {
    "@context": "https://schema.org",
    "@type": "WebAPI",
    name: "Wormhole HTTP API",
    serviceType: "Hosted Web Proxy API",
    url: DEFAULT_BACKEND_ORIGIN,
    documentation: `${SITE_ORIGIN}/docs/api`,
    termsOfService: `${GITHUB_REPO_URL}/blob/HEAD/LICENSE`,
    provider: PUBLISHER_ORG,
    knowsAbout: [
      "hosted web proxy",
      "iframe web proxy",
      "HTML and CSS URL rewriting",
      "SSRF protection",
      "server-side cookie jar",
      "byte metering",
    ],
    offers: {
      "@type": "Offer",
      name: "Wormhole HTTP API v1",
      price: "0",
      priceCurrency: "USD",
      url: `${SITE_ORIGIN}/docs/api`,
    },
  };
}
