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
    title: "Pricing and the Operator Trial",
    paragraphs: [
      "One trial per account: 10 minutes, or 40 MB. Audio and video are blocked on v1 during the trial.",
      "Then $12 / month for 200 GB. Overage is $0.03 / GB, paid with x402 USDC on Base from /dashboard. End users never pay.",
    ],
  },
  {
    value: "roadmap",
    title: "In-proxy Google and OAuth sign-in stays inside the embed",
    paragraphs: [
      "Browser TLS, HTML/CSS/JS rewriting, proxied WebSockets, and Google/OAuth redirects and popups all run inside the iframe on the /t/<token>/… tunnel.",
      "OAuth popups open as in-frame modals sharing the same Service Worker and browser-side cookie jar—isolated from your outer browser cookies.",
    ],
  },
  {
    value: "meter",
    title: "The meter stops the next fetch",
    paragraphs: [
      "Wormhole counts the upstream request and the response. On v2, that is ciphertext.",
      "Both budgets update together. At zero, new requests return HTTP 403, and an open tunnel closes with WebSocket Close 1008.",
    ],
  },
  {
    value: "demo",
    title: "Public demo and the signed-in browser",
    paragraphs: [
      "The anonymous demo token only loads https://fixture.local/*.",
      "Sign in at /demo for the free-tier browser. Start an Operator Trial at /dashboard for live /v1/sessions embeds.",
    ],
  },
] as const;

export function LimitsAccordion() {
  return (
    <section className="section home-reveal" aria-labelledby="limits-title">
      <div className="home-intro">
        <p className="eyebrow">Boundaries</p>
        <h2 id="limits-title">Pricing and current limits</h2>
        <p>The title is the short version. Open a row for the rest.</p>
      </div>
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
              <div className="limit-copy">
                {limit.paragraphs.map((paragraph) => (
                  <p key={paragraph}>{paragraph}</p>
                ))}
              </div>
            </AccordionPanel>
          </AccordionItem>
        ))}
      </Accordion>
    </section>
  );
}
