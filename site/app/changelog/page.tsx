import type { Metadata } from "next";
import { ChangelogNotes } from "@/components/changelog-notes";
import { VERSION } from "@/lib/release";

export const metadata: Metadata = {
  title: "Changelog",
  description:
    "Wormhole releases, starting at 0.1.0. Rewriter, meter, jar, guard, demos, and the listening proxy. No payment.",
};

export default function ChangelogPage() {
  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">Release history</p>
          <h1>Changelog</h1>
          <p className="lede">
            Versioning starts at 0.1.0. The current version is{" "}
            <span className="nums">{VERSION}</span>. This page is the release
            history. Payment is not in this release.
          </p>
        </header>
        <hr className="section-rule" />
        <ChangelogNotes />
      </article>
    </div>
  );
}
