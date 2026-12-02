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
    <article className="stack">
      <header className="section">
        <h1>Changelog</h1>
        <p className="lede">
          Versioning starts at 0.1.0. The current version is {VERSION}. This
          page is the release history. Payment is not in this release.
        </p>
      </header>
      <ChangelogNotes />
    </article>
  );
}
