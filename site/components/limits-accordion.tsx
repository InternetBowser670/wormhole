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
    value: "scripts",
    title: "Scripts are not rewritten",
    body: "Script source is left unchanged. A page that builds URLs in JavaScript leaves the proxy.",
  },
  {
    value: "cookies",
    title: "Cookies stay on the server",
    body: "Cookies stay in a server-side jar per end user and target site. They are not handed to the visitor’s browser.",
  },
  {
    value: "meter",
    title: "The meter stops the next fetch",
    body: "The meter counts the upstream request body plus the response body. The next fetch stops when either budget is 0.",
  },
  {
    value: "demo",
    title: "The demo is not an open proxy",
    body: "It only opens https://fixture.local/page, and only after a C++ server is deployed. Until then the button does not navigate.",
  },
] as const;

export function LimitsAccordion() {
  return (
    <section className="section" aria-labelledby="limits-title">
      <h2 id="limits-title">v1 limits</h2>
      <Accordion hiddenUntilFound defaultValue={["scripts"]}>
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
