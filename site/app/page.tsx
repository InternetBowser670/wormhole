import { EmbedDialog } from "@/components/embed-dialog";
import { FixtureDemo } from "@/components/fixture-demo";
import { Hero } from "@/components/hero";
import { HowTabs } from "@/components/how-tabs";
import { LimitsAccordion } from "@/components/limits-accordion";

export default function HomePage() {
  return (
    <div className="home-flow">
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
