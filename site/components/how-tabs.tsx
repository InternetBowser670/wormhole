"use client";

import { Tabs, TabsIndicator, TabsList, TabsPanel, TabsTab } from "@ui-sdk/react/tabs";

const steps = [
  {
    value: "embed",
    label: "Embed",
    body: "An embedder adds a React component. The component renders an iframe on Wormhole’s origin. The visitor’s browser receives a session URL and nothing else.",
  },
  {
    value: "fetch",
    label: "Fetch",
    body: "A visitor opens an http or https URL in that frame. Wormhole fetches the page and serves subresources through the same session.",
  },
  {
    value: "rewrite",
    label: "Rewrite",
    body: "Documents and stylesheets are rewritten: URL attributes, base, meta refresh, CSS url() and @import, and redirect Location. Script source is left as the site sent it.",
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
