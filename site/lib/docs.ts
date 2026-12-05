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
import { DOCS_NAV, type DocNavItem, type DocNavSection } from "@/lib/docs-nav";
import { VERSION } from "@/lib/release";

export { DOCS_NAV, type DocNavItem, type DocNavSection };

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
    "## When to Use Wormhole",
    "",
    "Reach for Wormhole when a user or codebase needs one of these specific jobs:",
    "",
    "- **Embed third-party websites inside an iframe safely**: Render public `http` or `https` pages inside a site or app via `<WormholeFrame>` on Wormhole's isolated origin so proxied pages cannot read your site's cookies or `localStorage`.",
    "- **Delegate SSRF defense, cookie isolation, and byte metering**: Wormhole validates target hosts and redirects against private/loopback/link-local IP ranges (with pinned DNS IP dialing), keeps target cookies in a per-user server-side jar, and meters upstream request + response bytes atomically.",
    "- **Provision browse sessions from any backend or script**: Authenticate server-side with `WORMHOLE_API_SECRET` (`whk_...`) against `https://wormhole-api.internetbowser.com`, call `POST /v1/users` then `POST /v1/sessions`, and pass only `iframeUrl` to the frontend—or use the `wormhole` CLI (`wormhole status`, `wormhole users create`, `wormhole sessions create`).",
    "- **Self-host a single-binary C++20 web proxy**: Deploy `server/src/http/wormhole` with SQLite WAL or PostgreSQL and `wormhole-lb`.",
    "",
    "When **not** to use Wormhole v1:",
    "",
    "- Do not use v1 for JS-heavy SPAs that build navigation URLs in client JavaScript, WebSockets, or in-proxy OAuth popups (v1 rewrites HTML and CSS only; script rewriting and WebSockets arrive in v2).",
    "- Do not use Wormhole for headless browser scraping or automated DOM extraction (it is a human-facing iframe proxy).",
    "- Do not implement billing or x402 top-ups (`POST /v1/topup` is unmounted in v1 and returns `404`).",
    "",
    "How an agent should call Wormhole:",
    "",
    "1. Inspect `https://wormhole.internetbowser.com/openapi.json` or `https://wormhole.internetbowser.com/agent-instructions.md`.",
    "2. Keep `WORMHOLE_API_SECRET` (`whk_...` from `/dashboard`) server-only; never place it in client bundles.",
    "3. Call `POST https://wormhole-api.internetbowser.com/v1/users` (`Authorization: Bearer <secret>`) -> save `usr_...`.",
    "4. Call `POST https://wormhole-api.internetbowser.com/v1/sessions` (`{\"userId\":\"usr_...\",\"ttlSeconds\":3600}`) -> return `{ iframeUrl, expiresAt, expiresIn }`.",
    "5. Render `<WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />` (see `/sdk`) or script with `wormhole` CLI (see `/cli`).",
    "",
    "## Developer Tools & Pages",
    "",
    "- [Wormhole API Documentation](https://wormhole.internetbowser.com/docs): Main developer documentation and v1 scope.",
    "- [Wormhole HTTP API Reference](https://wormhole.internetbowser.com/docs/api): Exact `/v1/users`, `/v1/sessions`, `/p/{token}/{targetUrl}`, and `/status` contracts.",
    "- [Wormhole CLI](https://wormhole.internetbowser.com/cli): Official CLI (`@internetbowser/wormhole-cli`) for status, users, sessions, proxy URLs, and cluster VMs.",
    "- [Wormhole SDK & React Embed](https://wormhole.internetbowser.com/sdk): `<WormholeFrame>` React/TypeScript component and vanilla DOM embed guide.",
    "- [Agent Instructions](https://wormhole.internetbowser.com/agent-instructions.md): Dedicated when-to-use and integration rules for coding agents.",
    "- [GitHub Organization (InternetBowser670)](https://github.com/InternetBowser670): Official GitHub organization.",
    "- [Wormhole GitHub Repository](https://github.com/InternetBowser670/wormhole): Source code for the C++20 proxy, CLI, React SDK, and site.",
    "",
    "## Machine-Readable Discovery",
    "",
    "- [OpenAPI Specification](https://wormhole.internetbowser.com/openapi.json): OpenAPI 3.1 schema for the Wormhole HTTP API (`/v1/users`, `/v1/sessions`, `/p/{token}/{targetUrl}`, `/status`, `/api/status`).",
    "- [API Catalog (RFC 9727)](https://wormhole.internetbowser.com/.well-known/api-catalog): Linkset describing Wormhole service endpoints, docs, and status probes.",
    "- [Complete Documentation](https://wormhole.internetbowser.com/llms-full.txt): Single concatenated Markdown document with all guides, code examples, and AI agent prompts.",
    "- [Live Status API](https://wormhole.internetbowser.com/api/status): JSON reachability and version probe for the hosted C++20 API server.",
    "- [Sitemap](https://wormhole.internetbowser.com/sitemap.xml): XML index of public Wormhole pages.",
    "- Markdown content negotiation: send `Accept: text/markdown` to any page on `https://wormhole.internetbowser.com/` (including 404 responses) to receive `text/markdown` with `Vary: Accept`.",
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
    "API Reference: https://wormhole.internetbowser.com/docs/api",
    "CLI: https://wormhole.internetbowser.com/cli",
    "SDK: https://wormhole.internetbowser.com/sdk",
    "Agent Instructions: https://wormhole.internetbowser.com/agent-instructions.md",
    "OpenAPI: https://wormhole.internetbowser.com/openapi.json",
    "API Catalog: https://wormhole.internetbowser.com/.well-known/api-catalog",
    "GitHub: https://github.com/InternetBowser670/wormhole",
    "Status: v1 release. v1 is free and does not mount POST /v1/topup.",
    "",
    "## When to Use Wormhole",
    "",
    "- Use Wormhole when embedding third-party http/https pages inside an isolated iframe (`<WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />`) with server-side HTML/CSS rewriting, SSRF protection (pinned DNS IPs), per-user cookie jars, and atomic byte metering.",
    "- Call `POST /v1/users` then `POST /v1/sessions` from your backend using `Authorization: Bearer <WORMHOLE_API_SECRET>`, or script with `wormhole` CLI (`cli/bin/wormhole.mjs`).",
    "- Do not use Wormhole v1 for JS-heavy SPAs that build navigation URLs in JavaScript, WebSockets, headless DOM scraping, or paid billing (`POST /v1/topup` returns 404 in v1).",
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
