import { EmbedDialog } from "@/components/embed-dialog";
import { FixtureDemo } from "@/components/fixture-demo";
import { Hero } from "@/components/hero";
import { HowTabs } from "@/components/how-tabs";
import { LimitsAccordion } from "@/components/limits-accordion";

export default function HomePage() {
  return (
    <div className="stack">
      <Hero />
      <HowTabs />
      <LimitsAccordion />
      <EmbedDialog />
      <FixtureDemo />
    </div>
  );
}
