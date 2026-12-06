"use client";

import { Tabs, TabsIndicator, TabsList, TabsPanel, TabsTab } from "@ui-sdk/react/tabs";

const steps = [
  {
    value: "embed",
    label: "Embed",
    body: "Your backend creates an end user and mints a short-lived browse session. <WormholeFrame> renders an isolated iframe on Wormhole’s origin—or your own verified custom domain—with zero client secrets.",
  },
  {
    value: "tunnel",
    label: "Tunnel",
    body: "By default (v2), the visitor’s browser opens an encrypted byte tunnel (/t/<token>/...) and performs TLS 1.2/1.3 directly to the target site through Wormhole’s SSRF-guarded C++20 relay. Wormhole carries ciphertext and meters bytes without reading headers, cookies, or bodies.",
  },
  {
    value: "rewrite",
    label: "Rewrite",
    body: "A browser Service Worker and C++20/WASM engine rewrite HTML, CSS, URLs, and JavaScript (modules, fetch, XHR, WebSockets, location, Workers, DOM setters, and isolated cookies/Storage) inside the frame, with a server-side v1 (/p/*) fallback when Service Workers are unavailable.",
  },
] as const;

export function HowTabs() {
  return (
    <section className="section" aria-labelledby="how-title">
      <h2 id="how-title">How a session works</h2>
      <Tabs defaultValue="embed" className="how-tabs">
        <TabsList aria-label="How Wormhole works">
          {steps.map((step) => (
            <TabsTab key={step.value} value={step.value}>
              {step.label}
            </TabsTab>
          ))}
          <TabsIndicator />
        </TabsList>
        {steps.map((step) => (
          <TabsPanel key={step.value} value={step.value} className="surface-panel">
            <p>{step.body}</p>
          </TabsPanel>
        ))}
      </Tabs>
    </section>
  );
}
