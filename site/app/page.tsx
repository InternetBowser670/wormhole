import type { Metadata } from "next";
import { EmbedDialog } from "@/components/embed-dialog";
import { FixtureDemo } from "@/components/fixture-demo";
import { Hero } from "@/components/hero";
import { HowTabs } from "@/components/how-tabs";
import { LimitsAccordion } from "@/components/limits-accordion";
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
    "Wormhole is a hosted C++20 web proxy and iframe embedding API. Create end users via POST /v1/users, mint browse sessions via POST /v1/sessions, and render rewritten http/https pages inside <WormholeFrame>.",
  keywords: [...HOMEPAGE_KEYWORDS],
  alternates: {
    canonical: SITE_ORIGIN,
  },
};

export default function HomePage() {
  const softwareJsonLd = buildSoftwareApplicationJsonLd();
  const webApiJsonLd = buildWebApiJsonLd();

  return (
    <div className="home-flow">
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(softwareJsonLd) }}
      />
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(webApiJsonLd) }}
      />
      <div className="hero-band">
        <div className="container">
          <Hero />
        </div>
      </div>

      <div className="container home-body">
        <div className="two-col-band">
          <HowTabs />
          <LimitsAccordion />
        </div>
        <hr className="section-rule" />
        <EmbedDialog />
        <hr className="section-rule" />
        <FixtureDemo />
      </div>
    </div>
  );
}
