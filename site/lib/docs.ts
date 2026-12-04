import fs from "node:fs";
import path from "node:path";
import matter from "gray-matter";
import rehypeSlug from "rehype-slug";
import rehypeStringify from "rehype-stringify";
import remarkGfm from "remark-gfm";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import rehypeShiki from "@shikijs/rehype";
import { unified } from "unified";
import { VERSION } from "@/lib/release";

export type DocNavItem = {
  slug: string;
  href: string;
  title: string;
  shortTitle?: string;
  badge?: string;
};

export type DocNavSection = {
  id: string;
  title: string;
  items: DocNavItem[];
};

export type DocHeading = {
  id: string;
  text: string;
  level: 2 | 3;
};

export type DocSearchEntry = {
  slug: string;
  href: string;
  section: string;
  title: string;
  description: string;
  headings: string[];
  body: string;
};

export type DocPage = {
  slug: string;
  href: string;
  section: string;
  title: string;
  description: string;
  eyebrow: string;
  badge?: string;
  rawMarkdown: string;
  html: string;
  headings: DocHeading[];
  prev: DocNavItem | null;
  next: DocNavItem | null;
};

export const DOCS_NAV: readonly DocNavSection[] = [
  {
    id: "getting-started",
    title: "Getting Started",
    items: [
      {
        slug: "index",
        href: "/docs",
        title: "Overview & v1 Scope",
        shortTitle: "Overview",
        badge: `v${VERSION}`,
      },
      {
        slug: "agent-prompts",
        href: "/docs/agent-prompts",
        title: "AI Agent Setup & Prompts",
        shortTitle: "AI Agent Setup",
        badge: "Fastest",
      },
      {
        slug: "quickstart",
        href: "/docs/quickstart",
        title: "Manual Setup Guide",
        shortTitle: "Manual Setup",
      },
    ],
  },
  {
    id: "integration",
    title: "Integration & Code",
    items: [
      {
        slug: "examples",
        href: "/docs/examples",
        title: "Code Examples",
        shortTitle: "Code Examples",
      },
      {
        slug: "react-embed",
        href: "/docs/react-embed",
        title: "<WormholeFrame> & Iframe Shell",
        shortTitle: "React & Iframe Shell",
      },
      {
        slug: "static-sites",
        href: "/docs/static-sites",
        title: "Static Sites & Serverless Backends",
        shortTitle: "Static Sites",
      },
    ],
  },
  {
    id: "reference",
    title: "Reference & Operations",
    items: [
      {
        slug: "api",
        href: "/docs/api",
        title: "HTTP API Reference",
        shortTitle: "API Reference",
      },
      {
        slug: "concepts",
        href: "/docs/concepts",
        title: "Metering, Cookies & Security",
        shortTitle: "Metering & Security",
      },
      {
        slug: "self-hosting",
        href: "/docs/self-hosting",
        title: "Self-Hosting & Deployment",
        shortTitle: "Self-Hosting",
      },
      {
        slug: "wsl",
        href: "/docs/wsl",
        title: "Local Development on Windows (WSL)",
        shortTitle: "Windows (WSL)",
      },
      {
        slug: "roadmap",
        href: "/docs/roadmap",
        title: "Limitations & Roadmap",
        shortTitle: "Roadmap",
      },
    ],
  },
];

const CONTENT_DIR = path.join(process.cwd(), "content", "docs");

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function decodeHtmlEntities(value: string): string {
  return value
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex) =>
      String.fromCodePoint(Number.parseInt(hex, 16)),
    )
    .replace(/&#([0-9]+);/g, (_m, dec) =>
      String.fromCodePoint(Number.parseInt(dec, 10)),
    )
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&");
}

function stripTags(html: string): string {
  return decodeHtmlEntities(html.replace(/<[^>]+>/g, "")).trim();
}

function parseMetaTitle(rawMeta: string | undefined): string | null {
  if (!rawMeta) return null;
  const quoted = rawMeta.match(/title="([^"]+)"/) || rawMeta.match(/title='([^']+)'/);
  if (quoted) return quoted[1];
  const bare = rawMeta.match(/title=([^\s]+)/);
  return bare ? bare[1] : null;
}

const markdownProcessor = unified()
  .use(remarkParse)
  .use(remarkGfm)
  .use(remarkRehype, { allowDangerousHtml: true })
  .use(rehypeSlug)
  .use(rehypeShiki, {
    themes: {
      light: "vitesse-light",
      dark: "vitesse-dark",
    },
    defaultColor: false,
    transformers: [
      {
        name: "wormhole-code-meta",
        pre(node) {
          const lang = this.options.lang || "text";
          node.properties["data-language"] = lang;
          const title = parseMetaTitle(this.options.meta?.__raw);
          if (title) {
            node.properties["data-title"] = title;
          }
        },
      },
    ],
  })
  .use(rehypeStringify, { allowDangerousHtml: true });

async function renderMarkdownFragment(markdown: string): Promise<string> {
  const file = await markdownProcessor.process(markdown);
  return String(file);
}

/**
 * Expands custom Wormhole doc directives into semantic HTML containers and
 * replaces them with single-line HTML comment placeholders while the
 * surrounding Markdown runs through unified/remark/Shiki. Restoring the blocks
 * after Markdown parsing prevents blank lines inside `:::prompt`, `::::tabs`,
 * or callout blocks from terminating CommonMark HTML blocks and corrupting
 * rendered content.
 *
 * - ::::tabs ... :::tab Label ... ::: ... ::::
 * - :::prompt title="..." agents="..." ... :::
 * - :::warning|info|tip|caution Optional Title ... :::
 */
async function renderMarkdownWithDirectives(
  source: string,
  state: { tabGroupCounter: number } = { tabGroupCounter: 0 },
): Promise<string> {
  const normalized = source.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  const output: string[] = [];
  const blocks: string[] = [];
  let i = 0;

  const pushBlock = (html: string) => {
    const idx = blocks.push(html) - 1;
    output.push("", `<!--WORMHOLE_BLOCK_${idx}-->`, "");
  };

  while (i < lines.length) {
    const line = lines[i];

    // 1. Tab group: ::::tabs ... ::::
    if (line.trim() === "::::tabs") {
      state.tabGroupCounter += 1;
      const groupId = `doc-tabs-${state.tabGroupCounter}`;
      i += 1;
      const tabs: Array<{ label: string; body: string }> = [];
      let currentLabel: string | null = null;
      let currentBody: string[] = [];

      while (i < lines.length && lines[i].trim() !== "::::") {
        const tabMatch = lines[i].match(/^:::tab\s+(.+)$/);
        if (tabMatch) {
          if (currentLabel !== null) {
            tabs.push({ label: currentLabel, body: currentBody.join("\n").trim() });
          }
          currentLabel = tabMatch[1].trim();
          currentBody = [];
          i += 1;
          continue;
        }
        if (lines[i].trim() === ":::" && currentLabel !== null) {
          tabs.push({ label: currentLabel, body: currentBody.join("\n").trim() });
          currentLabel = null;
          currentBody = [];
          i += 1;
          continue;
        }
        if (currentLabel !== null) {
          currentBody.push(lines[i]);
        }
        i += 1;
      }
      if (currentLabel !== null) {
        tabs.push({ label: currentLabel, body: currentBody.join("\n").trim() });
      }
      if (i < lines.length && lines[i].trim() === "::::") {
        i += 1;
      }

      const renderedTabs = await Promise.all(
        tabs.map(async (tab, idx) => {
          const panelHtml = await renderMarkdownWithDirectives(tab.body, state);
          return { label: tab.label, idx, panelHtml };
        }),
      );

      const buttonsHtml = renderedTabs
        .map(
          ({ label, idx }) =>
            `<button type="button" class="doc-tab-btn" role="tab" id="${groupId}-tab-${idx}" aria-controls="${groupId}-panel-${idx}" aria-selected="${idx === 0 ? "true" : "false"}" tabindex="${idx === 0 ? "0" : "-1"}" data-tab-index="${idx}">${escapeHtml(label)}</button>`,
        )
        .join("");

      const panelsHtml = renderedTabs
        .map(
          ({ idx, panelHtml }) =>
            `<div class="doc-tab-panel" role="tabpanel" id="${groupId}-panel-${idx}" aria-labelledby="${groupId}-tab-${idx}" data-tab-panel="${idx}"${idx === 0 ? "" : " hidden"}>${panelHtml}</div>`,
        )
        .join("");

      pushBlock(
        `<div class="doc-tabs" data-doc-tabs="true"><div class="doc-tab-list" role="tablist">${buttonsHtml}</div>${panelsHtml}</div>`,
      );
      continue;
    }

    // 2. Agent prompt block: :::prompt title="..." agents="..."
    const promptMatch = line.match(/^:::prompt\s*(.*)$/);
    if (promptMatch) {
      const attrs = promptMatch[1];
      const titleMatch = attrs.match(/title="([^"]+)"/);
      const agentsMatch = attrs.match(/agents="([^"]+)"/);
      const title = titleMatch ? titleMatch[1] : "Agent prompt";
      const agents = agentsMatch ? agentsMatch[1] : "Coding agents";
      i += 1;
      const bodyLines: string[] = [];
      while (i < lines.length && lines[i].trim() !== ":::") {
        bodyLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length && lines[i].trim() === ":::") {
        i += 1;
      }
      const promptText = bodyLines.join("\n").trim();
      pushBlock(
        `<section class="doc-prompt" data-doc-prompt="true">` +
          `<div class="doc-prompt-head">` +
          `<div class="doc-prompt-meta">` +
          `<span class="doc-prompt-badge">Agent prompt</span>` +
          `<strong class="doc-prompt-title">${escapeHtml(title)}</strong>` +
          `<span class="doc-prompt-agents">${escapeHtml(agents)}</span>` +
          `</div>` +
          `<button type="button" class="doc-copy-btn" data-copy-prompt="true">Copy prompt</button>` +
          `</div>` +
          `<pre class="doc-prompt-body"><code>${escapeHtml(promptText)}</code></pre>` +
          `</section>`,
      );
      continue;
    }

    // 3. Callout block: :::warning|info|tip|caution Optional Title
    const calloutMatch = line.match(/^:::(warning|info|tip|caution)(?:\s+(.*))?$/);
    if (calloutMatch) {
      const kind = calloutMatch[1];
      const defaultTitles: Record<string, string> = {
        warning: "Important",
        info: "Note",
        tip: "Tip",
        caution: "Important",
      };
      const title = calloutMatch[2]?.trim() || defaultTitles[kind];
      i += 1;
      const bodyLines: string[] = [];
      while (i < lines.length && lines[i].trim() !== ":::") {
        bodyLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length && lines[i].trim() === ":::") {
        i += 1;
      }
      const innerHtml = await renderMarkdownWithDirectives(bodyLines.join("\n").trim(), state);
      pushBlock(
        `<aside class="doc-callout doc-callout-${kind}" role="note">` +
          `<p class="doc-callout-title">${escapeHtml(title)}</p>` +
          `<div class="doc-callout-body">${innerHtml}</div>` +
          `</aside>`,
      );
      continue;
    }

    output.push(line);
    i += 1;
  }

  const rendered = await renderMarkdownFragment(output.join("\n"));
  if (blocks.length === 0) return rendered;
  return rendered.replace(/<!--WORMHOLE_BLOCK_(\d+)-->/g, (_match, rawIndex) => {
    const block = blocks[Number(rawIndex)];
    return block ?? "";
  });
}

function extractHeadings(html: string): DocHeading[] {
  const headings: DocHeading[] = [];
  const regex = /<h([23])\s+[^>]*id="([^"]+)"[^>]*>([\s\S]*?)<\/h\1>/g;
  let match = regex.exec(html);
  while (match !== null) {
    const level = Number(match[1]) as 2 | 3;
    const id = match[2];
    const text = stripTags(match[3]);
    if (id && text) {
      headings.push({ id, text, level });
    }
    match = regex.exec(html);
  }
  return headings;
}

function getFlatNav(): Array<{ section: string; item: DocNavItem }> {
  const flat: Array<{ section: string; item: DocNavItem }> = [];
  for (const section of DOCS_NAV) {
    for (const item of section.items) {
      flat.push({ section: section.title, item });
    }
  }
  return flat;
}

export function getAllDocSlugs(): string[] {
  return getFlatNav()
    .map((entry) => entry.item.slug)
    .filter((slug) => slug !== "index");
}

export async function getDocPage(slug: string): Promise<DocPage | null> {
  "use cache";
  return loadDocPage(slug);
}

async function loadDocPage(slug: string): Promise<DocPage | null> {
  const flat = getFlatNav();
  const index = flat.findIndex((entry) => entry.item.slug === slug);
  if (index === -1) return null;

  const entry = flat[index];
  const filePath = path.join(CONTENT_DIR, `${slug}.md`);
  if (!fs.existsSync(filePath)) return null;

  const rawFile = fs.readFileSync(filePath, "utf8").replaceAll("{{VERSION}}", VERSION);
  const parsed = matter(rawFile);
  const frontmatter = parsed.data as {
    title?: string;
    description?: string;
    eyebrow?: string;
    badge?: string;
  };

  const html = await renderMarkdownWithDirectives(parsed.content);
  const headings = extractHeadings(html);

  return {
    slug,
    href: entry.item.href,
    section: entry.section,
    title: frontmatter.title || entry.item.title,
    description: frontmatter.description || "",
    eyebrow: frontmatter.eyebrow || entry.section,
    badge: frontmatter.badge || entry.item.badge,
    rawMarkdown: parsed.content.trim(),
    html,
    headings,
    prev: index > 0 ? flat[index - 1].item : null,
    next: index + 1 < flat.length ? flat[index + 1].item : null,
  };
}

export async function getDocsSearchIndex(): Promise<DocSearchEntry[]> {
  "use cache";
  const flat = getFlatNav();
  const entries: DocSearchEntry[] = [];
  for (const { section, item } of flat) {
    const page = await getDocPage(item.slug);
    if (!page) continue;
    const plainBody = page.rawMarkdown
      .replace(/```[\s\S]*?```/g, " ")
      .replace(/^:::+.*$/gm, " ")
      .replace(/[#*_`>\[\]()]/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 1400);
    entries.push({
      slug: page.slug,
      href: page.href,
      section,
      title: page.title,
      description: page.description,
      headings: page.headings.map((h) => h.text),
      body: plainBody,
    });
  }
  return entries;
}

export async function buildLlmsTxt(): Promise<string> {
  const flat = getFlatNav();
  const lines: string[] = [
    `# Wormhole Documentation (v${VERSION})`,
    "",
    "> Wormhole is a hosted C++20 web proxy for site operators. Embedders create end users (`POST /v1/users`), mint short-lived browse sessions (`POST /v1/sessions`), and render `<WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />`. v1 is free (`POST /v1/topup` is unmounted) and rewrites HTML and CSS on the server (leaving JavaScript untouched).",
    "",
    "Full concatenated documentation for coding agents: https://wormhole.internetbowser.com/llms-full.txt",
    "",
  ];

  for (const section of DOCS_NAV) {
    lines.push(`## ${section.title}`);
    lines.push("");
    for (const item of section.items) {
      const page = await getDocPage(item.slug);
      const desc = page?.description ? `: ${page.description}` : "";
      lines.push(`- [${item.title}](https://wormhole.internetbowser.com${item.href})${desc}`);
    }
    lines.push("");
  }

  lines.push(`Total pages: ${flat.length}`);
  return lines.join("\n");
}

export async function buildLlmsFullTxt(): Promise<string> {
  const flat = getFlatNav();
  const sections: string[] = [
    `# Wormhole Complete Documentation (v${VERSION})`,
    "",
    "Source: https://wormhole.internetbowser.com/docs",
    "Status: v1 release. v1 is free and does not mount POST /v1/topup.",
    "",
  ];

  for (const { section, item } of flat) {
    const page = await getDocPage(item.slug);
    if (!page) continue;
    sections.push("---");
    sections.push("");
    sections.push(`# ${page.title}`);
    sections.push(`Section: ${section} | URL: https://wormhole.internetbowser.com${page.href}`);
    if (page.description) {
      sections.push(`Summary: ${page.description}`);
    }
    sections.push("");
    sections.push(page.rawMarkdown);
    sections.push("");
  }

  return sections.join("\n");
}
