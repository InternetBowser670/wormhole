import Link from "next/link";
import type { ReactNode } from "react";
import type { Block, Inline, LegalDoc } from "@/lib/legal";
import { POLICY_UPDATED, POLICY_UPDATED_LABEL } from "@/lib/legal";

function renderInline(parts: Inline[]) {
  return parts.map((part, index) => {
    if (typeof part === "string") {
      return <span key={index}>{part}</span>;
    }
    if (part.t === "code") {
      return <code key={index}>{part.text}</code>;
    }
    if (part.href.startsWith("http://") || part.href.startsWith("https://") || part.href.startsWith("mailto:")) {
      return (
        <a key={index} href={part.href}>
          {part.label}
        </a>
      );
    }
    return (
      <Link key={index} href={part.href}>
        {part.label}
      </Link>
    );
  });
}

function renderBlock(block: Block, index: number) {
  if (block.t === "p") {
    return <p key={index}>{renderInline(block.c)}</p>;
  }
  const List = block.t === "ol" ? "ol" : "ul";
  return (
    <List key={index}>
      {block.items.map((item, itemIndex) => (
        <li key={itemIndex}>{renderInline(item)}</li>
      ))}
    </List>
  );
}

export function LegalDocument({
  doc,
  extraToc = [],
  children,
}: {
  doc: LegalDoc;
  extraToc?: { id: string; title: string }[];
  children?: ReactNode;
}) {
  const toc = [...doc.sections.map((section) => ({ id: section.id, title: section.title })), ...extraToc];

  return (
    <article className="stack legal-doc">
      <header className="page-head">
        <p className="eyebrow">{doc.eyebrow}</p>
        <h1>{doc.title}</h1>
        <p className="lede">{doc.lede}</p>
        <p className="aside">
          Updated <time dateTime={POLICY_UPDATED}>{POLICY_UPDATED_LABEL}</time>
        </p>
      </header>
      <nav aria-label="On this page">
        <ul className="legal-toc" role="list">
          {toc.map((item) => (
            <li key={item.id}>
              <a href={`#${item.id}`}>{item.title}</a>
            </li>
          ))}
        </ul>
      </nav>
      {doc.sections.map((section) => (
        <section className="section" key={section.id} id={section.id}>
          <h2>{section.title}</h2>
          {section.blocks.map((block, index) => renderBlock(block, index))}
        </section>
      ))}
      {children}
    </article>
  );
}
