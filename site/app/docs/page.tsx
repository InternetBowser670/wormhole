import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DocsShell } from "@/components/docs/docs-shell";
import { DOCS_NAV, getDocPage, getDocsSearchIndex } from "@/lib/docs";

export const metadata: Metadata = {
  title: "Docs",
  description:
    "Early-adopter setup guide, code examples, AI agent prompts, HTTP API reference, and self-hosting docs for Wormhole v1.",
};

export default async function DocsIndexPage() {
  const [page, searchIndex] = await Promise.all([
    getDocPage("index"),
    getDocsSearchIndex(),
  ]);

  if (!page) notFound();

  return <DocsShell page={page} nav={DOCS_NAV} searchIndex={searchIndex} />;
}
