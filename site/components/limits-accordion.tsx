"use client";

import {
  Accordion,
  AccordionHeader,
  AccordionItem,
  AccordionPanel,
  AccordionTrigger,
} from "@ui-sdk/react/accordion";
import { ChevronIcon } from "@/components/icons";

const limits = [
  {
    value: "pricing",
    title: "Pricing & Operator Trial ($12 / month)",
    body: "New operator accounts get a free one-time trial (10 minutes or 40 MB, whichever comes first; audio/video streams blocked on v1). After the trial, the Operator plan is $12 / month for 200 GB included, then $0.03 / GB overage—paid via x402 USDC on Base from /dashboard. End users never pay.",
  },
  {
    value: "roadmap",
    title: "In-proxy OAuth popups are still planned",
    body: "v2 runs browser-side TLS, HTML/CSS/JS/WASM rewriting (ES modules, fetch, XHR, location, Workers, cookies, and scoped Storage), and proxied ws:// / wss:// WebSockets over the /t/<token>/... tunnel. In-proxy Google/OAuth popups and X-Frame-Options fallbacks are the remaining v2 milestone.",
  },
  {
    value: "meter",
    title: "The meter stops the next fetch or stream",
    body: "Wormhole counts upstream request plus response bytes (ciphertext on v2) atomically against both the end user and embedder budgets. Once either hits 0, new requests return HTTP 403 and active v2 tunnels close with WebSocket Close 1008.",
  },
  {
    value: "demo",
    title: "Public demo vs. signed-in browser demo",
    body: "The anonymous demo token is strictly locked to https://fixture.local/*. Sign in with Google at /demo for the free-tier browser demo, or activate your Operator Trial at /dashboard to test live /v1/sessions embeds.",
  },
] as const;

export function LimitsAccordion() {
  return (
    <section className="section" aria-labelledby="limits-title">
      <h2 id="limits-title">Pricing &amp; current boundaries</h2>
      <Accordion hiddenUntilFound defaultValue={["pricing"]}>
        {limits.map((limit) => (
          <AccordionItem key={limit.value} value={limit.value}>
            <AccordionHeader>
              <AccordionTrigger>
                <ChevronIcon />
                <span>{limit.title}</span>
              </AccordionTrigger>
            </AccordionHeader>
            <AccordionPanel>
              <p>{limit.body}</p>
            </AccordionPanel>
          </AccordionItem>
        ))}
      </Accordion>
    </section>
  );
}
