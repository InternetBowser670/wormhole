import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DocsShell } from "@/components/docs/docs-shell";
import { SITE_ORIGIN } from "@/lib/api-error";
import { DOCS_NAV, getAllDocSlugs, getDocPage, getDocsSearchIndex } from "@/lib/docs";

export function generateStaticParams() {
  return getAllDocSlugs().map((slug) => ({ slug }));
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ slug: string }>;
}): Promise<Metadata> {
  const { slug } = await params;
  const page = await getDocPage(slug);
  if (!page) {
    return { title: "Wormhole API Docs" };
  }
  return {
    title: `${page.title} · Docs`,
    description: page.description,
    alternates: {
      canonical: `${SITE_ORIGIN}${page.href}`,
    },
  };
}

export default async function DocsSlugPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const { slug } = await params;
  const [page, searchIndex] = await Promise.all([
    getDocPage(slug),
    getDocsSearchIndex(),
  ]);

  if (!page) notFound();

  return <DocsShell page={page} nav={DOCS_NAV} searchIndex={searchIndex} />;
}
