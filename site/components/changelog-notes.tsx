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
      {releases.map((release, index) => (
        <section
          key={release.version}
          className="release-entry"
          aria-labelledby={`v-${release.version}`}
        >
          <div className="release-meta">
            <div className="release-heading-row">
              <h2 id={`v-${release.version}`} className="nums">
                {release.version}
              </h2>
              {index === 0 ? (
                <span className="status-chip" data-tone="on">
                  Latest
                </span>
              ) : null}
            </div>
            <p className="release-date">
              <time dateTime={release.date}>{release.displayDate}</time>
            </p>
          </div>
          <div className="release-body">
            <p className="release-summary">{release.summary}</p>
            <Accordion
              hiddenUntilFound
              defaultValue={
                index === 0 && release.notes[0]
                  ? [release.notes[0].id]
                  : release.version === "0.1.0"
                    ? ["rewriter"]
                    : []
              }
            >
              {release.notes.map((note) => (
                <AccordionItem key={note.id} value={note.id}>
                  <AccordionHeader>
                    <AccordionTrigger>
                      <ChevronIcon />
                      <span>{note.title}</span>
                    </AccordionTrigger>
                  </AccordionHeader>
                  <AccordionPanel>
                    <p>{note.body}</p>
                  </AccordionPanel>
                </AccordionItem>
              ))}
            </Accordion>
          </div>
        </section>
      ))}
    </div>
  );
}
