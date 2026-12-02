"use client";

import { useState } from "react";
import {
  Dialog,
  DialogBackdrop,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
  DialogTrigger,
} from "@ui-sdk/react/dialog";
import { EMBED_SNIPPET } from "@/lib/release";

export function EmbedDialog() {
  const [status, setStatus] = useState("");

  async function copySnippet() {
    try {
      await navigator.clipboard.writeText(EMBED_SNIPPET);
      setStatus("Copied to the clipboard.");
    } catch {
      setStatus("Clipboard access failed. Select the snippet and copy it.");
    }
  }

  return (
    <section className="section" aria-labelledby="embed-title">
      <h2 id="embed-title">Embed</h2>
      <p className="lede">
        Shown as text. This site does not load the component as a dependency.
      </p>
      <pre>
        <code>{EMBED_SNIPPET}</code>
      </pre>
      <Dialog
        onOpenChange={(open) => {
          if (open) {
            setStatus("");
          }
        }}
      >
        <DialogTrigger className="button">Copy embed</DialogTrigger>
        <DialogBackdrop />
        <DialogContent initialFocus="#copy-embed-button">
          <DialogTitle render={<h1 className="dialog-title" />}>Embed snippet</DialogTitle>
          <DialogDescription>
            The call an embedder puts on their page. Press outside this panel,
            or Close, to dismiss it.
          </DialogDescription>
          <pre>
            <code>{EMBED_SNIPPET}</code>
          </pre>
          <p className="status-line" role="status">
            {status}
          </p>
          <div className="actions">
            <button
              id="copy-embed-button"
              className="button primary"
              type="button"
              onClick={() => {
                void copySnippet();
              }}
            >
              Copy
            </button>
            <DialogClose className="button">Close</DialogClose>
          </div>
        </DialogContent>
      </Dialog>
    </section>
  );
}
