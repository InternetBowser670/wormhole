"use client";

import Link from "next/link";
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
import { CopyIcon } from "@/components/icons";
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
    <section className="section embed-band" aria-labelledby="embed-title">
      <div className="embed-copy">
        <p className="eyebrow">Integration</p>
        <h2 id="embed-title">Embed</h2>
        <p className="lede">
          Shown as text. This site does not load the component as a dependency.
        </p>
        <p className="aside">
          Using Claude Code, Codex, Cursor, Windsurf, or Antigravity? Let your
          agent wire up the backend session route and{" "}
          <code>&lt;WormholeFrame&gt;</code> in one shot.
        </p>
        <div className="actions">
          <Link className="button primary" href="/docs/agent-prompts">
            Set up with an AI agent
          </Link>
          <Link className="button" href="/sdk">
            Wormhole SDK
          </Link>
          <Link className="button" href="/cli">
            Wormhole CLI
          </Link>
          <a className="button" href="/llms-full.txt">
            /llms-full.txt
          </a>
        </div>
      </div>
      <div className="code-card">
        <div className="code-card-head">
          <span className="code-card-label">WormholeFrame.tsx</span>
          <Dialog
            onOpenChange={(open) => {
              if (open) {
                setStatus("");
              }
            }}
          >
            <DialogTrigger className="button compact">
              <CopyIcon />
              <span>Copy embed</span>
            </DialogTrigger>
            <DialogBackdrop />
            <DialogContent initialFocus="#copy-embed-button">
              <DialogTitle render={<h2 className="dialog-title" />}>
                Embed snippet
              </DialogTitle>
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
        </div>
        <pre className="code-card-pre">
          <code>{EMBED_SNIPPET}</code>
        </pre>
      </div>
    </section>
  );
}
