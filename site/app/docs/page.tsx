import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DocsShell } from "@/components/docs/docs-shell";
import { SITE_ORIGIN } from "@/lib/api-error";
import { DOCS_NAV, getDocPage, getDocsSearchIndex } from "@/lib/docs";

export const metadata: Metadata = {
  title: {
    absolute: "Wormhole API Documentation & Developer Guide · Wormhole",
  },
  description:
    "Official Wormhole API documentation: setup guide, code examples, AI agent prompts, HTTP API reference (POST /v1/users, POST /v1/sessions), CLI, SDK, and self-hosting docs.",
  alternates: {
    canonical: `${SITE_ORIGIN}/docs`,
  },
};

export default async function DocsIndexPage() {
  const [page, searchIndex] = await Promise.all([
    getDocPage("index"),
    getDocsSearchIndex(),
  ]);

  if (!page) notFound();

  return <DocsShell page={page} nav={DOCS_NAV} searchIndex={searchIndex} />;
}
