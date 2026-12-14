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
      "Wormhole is a hosted C++20 web proxy and iframe embedding API with a v2 encrypted byte tunnel (/t/<token>/...), browser-side TLS 1.2/1.3, HTML/CSS/JS/WASM rewriting, proxied WebSockets, custom domains, and x402 operator billing ($12 / 200 GB), plus a server-side v1 fallback.",
    keywords: HOMEPAGE_KEYWORDS.join(", "),
    featureList: [
      "v2 encrypted byte tunnel (/t/<token>/...) with browser-side TLS 1.2/1.3",
      "Browser-side C++20/WASM HTML, CSS, URL, and JavaScript rewriting & runtime virtualization",
      "Proxied ws:// and wss:// WebSockets over the encrypted byte tunnel",
      "On-demand Hybrid Remote Chromium (/r/<token>/ws) for in-frame Google OAuth with two-way cookie handoff",
      "SSRF address guard with pinned public IP dialing and egress IP rotation",
      "Per-user browser-side and server-side cookie jars",
      "Atomic SQLite WAL and PostgreSQL byte metering with x402 v2 billing ($12 / 200 GB)",
      "React <WormholeFrame> iframe embed SDK and zero-code custom-domain serving",
      "Official Wormhole CLI for user, session, and cluster automation",
    ],
    offers: {
      "@type": "Offer",
      name: "Wormhole v2 Operator Trial & Hosted Proxy",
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
      "encrypted byte tunnel",
      "browser-side TLS",
      "HTML CSS and JavaScript rewriting",
      "proxied WebSockets",
      "SSRF protection",
      "byte metering",
    ],
    offers: {
      "@type": "Offer",
      name: "Wormhole v2 Operator Plan ($12 / 200 GB, $0.03 / GB overage)",
      price: "12.00",
      priceCurrency: "USD",
      url: `${SITE_ORIGIN}/docs/api`,
    },
  };
}
