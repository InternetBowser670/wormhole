import type { Metadata } from "next";
import { EmbedDialog } from "@/components/embed-dialog";
import { HomeMotion } from "@/components/home-motion";
import { Hero } from "@/components/hero";
import { HomeHighlights } from "@/components/home-highlights";
import { OAuthArchitecture } from "@/components/oauth-architecture";
import { SessionWalkthrough } from "@/components/session-walkthrough";
import { Pricing } from "@/components/pricing";
import { SITE_ORIGIN } from "@/lib/api-error";
import {
  buildSoftwareApplicationJsonLd,
  buildWebApiJsonLd,
  HOMEPAGE_KEYWORDS,
} from "@/lib/structured-data";

export const metadata: Metadata = {
  title: {
    absolute: "Wormhole — Hosted Web Proxy & Iframe Embedding API",
  },
  description:
    "Wormhole is a hosted C++20 web proxy and iframe embedding API with a v2 encrypted byte tunnel, browser-side TLS and HTML/CSS/JS rewriting, custom domains, and x402 operator billing ($12 / 200 GB).",
  keywords: [...HOMEPAGE_KEYWORDS],
  alternates: {
    canonical: SITE_ORIGIN,
  },
};

export default function HomePage() {
  const softwareJsonLd = buildSoftwareApplicationJsonLd();
  const webApiJsonLd = buildWebApiJsonLd();

  return (
    <HomeMotion>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(softwareJsonLd) }}
      />
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(webApiJsonLd) }}
      />
      <Hero />

      <div className="home-body">
        <HomeHighlights />
        <SessionWalkthrough />
        <OAuthArchitecture />
        <Pricing />
        <EmbedDialog />
      </div>
    </HomeMotion>
  );
}
