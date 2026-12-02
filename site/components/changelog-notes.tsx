"use client";

import {
  Accordion,
  AccordionHeader,
  AccordionItem,
  AccordionPanel,
  AccordionTrigger,
} from "@ui-sdk/react/accordion";
import { ChevronIcon } from "@/components/icons";
import { releases } from "@/lib/release";

export function ChangelogNotes() {
  return (
    <div className="release-list">
      {releases.map((release) => (
        <section key={release.version} className="section" aria-labelledby={`v-${release.version}`}>
          <h2 id={`v-${release.version}`}>{release.version}</h2>
          <p>
            <time dateTime={release.date}>{release.displayDate}</time>
          </p>
          <p>{release.summary}</p>
          <Accordion hiddenUntilFound defaultValue={["rewriter"]}>
            {release.notes.map((note) => (
              <AccordionItem key={note.id} value={note.id}>
                <AccordionHeader>
                  <AccordionTrigger>
                    {note.title}
                    <ChevronIcon />
                  </AccordionTrigger>
                </AccordionHeader>
                <AccordionPanel>
                  <p>{note.body}</p>
                </AccordionPanel>
              </AccordionItem>
            ))}
          </Accordion>
        </section>
      ))}
    </div>
  );
}
