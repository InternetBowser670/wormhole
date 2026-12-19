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
  readingMinutes: number;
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

function getDirectiveAttr(attrs: string, name: string): string | null {
  const quoted =
    attrs.match(new RegExp(`${name}="([^"]*)"`)) ||
    attrs.match(new RegExp(`${name}='([^']*)'`));
  return quoted ? quoted[1] : null;
}

function formatPromptInline(text: string): string {
  const withoutBold = text.replace(/\*\*([^*]+)\*\*/g, "$1");
  return escapeHtml(withoutBold).replace(/`([^`]+)`/g, "<code>$1</code>");
}

function promptStepLabel(text: string): { label: string; shortened: boolean } {
  const cleaned = text.replace(/\s+that:?$/i, "").replace(/:$/, "").trim();
  const colon = cleaned.indexOf(":");
  const prefix = colon > 0 ? cleaned.slice(0, colon) : "";
  const chosen =
    colon > 0 && colon <= 48 && cleaned.length > colon + 48 && !prefix.includes("`")
      ? prefix
      : cleaned;
  if (chosen.length <= 118) {
    return { label: chosen, shortened: chosen !== text.trim() };
  }
  const window = chosen.slice(0, 119);
  const breakAt = Math.max(window.lastIndexOf(", "), window.lastIndexOf(" and "), window.lastIndexOf("; "));
  const spaceAt = window.lastIndexOf(" ");
  let cut = breakAt >= 48 ? breakAt : spaceAt >= 48 ? spaceAt : 118;
  const openParen = chosen.lastIndexOf("(", cut);
  const closeParen = chosen.lastIndexOf(")", cut);
  if (openParen > closeParen && openParen >= 48) cut = openParen;
  const label = chosen
    .slice(0, cut)
    .replace(/[(:,\s]+$/, "")
    .replace(/\s+(and|or)$/i, "");
  return { label, shortened: true };
}

function renderPromptOutline(promptText: string): { outlineHtml: string; shortened: boolean } {
  const lines = promptText.replace(/\r\n/g, "\n").split("\n");
  const leadLines: string[] = [];
  let index = 0;
  while (index < lines.length && lines[index].trim() === "") index += 1;
  while (index < lines.length && lines[index].trim() !== "") {
    leadLines.push(lines[index].trim());
    index += 1;
  }
  const leadEnd = index;
  const lead = leadLines.join(" ");

  let actionAt = -1;
  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    const trimmed = lines[lineIndex].trim();
    if (/^(Tasks|Generate):\s*$/i.test(trimmed) || /^Check every item\b/i.test(trimmed)) {
      actionAt = lineIndex;
      break;
    }
  }

  const steps: string[] = [];
  if (actionAt !== -1) {
    for (let lineIndex = actionAt + 1; lineIndex < lines.length; lineIndex += 1) {
      const match = lines[lineIndex].match(/^(\d+)\.\s+(.*)$/);
      if (match) steps.push(match[2].trim());
    }
  }

  const labeled = steps.map((step) => promptStepLabel(step));
  const shortened = labeled.some((step) => step.shortened);
  const hasHiddenContract =
    actionAt > leadEnd && lines.slice(leadEnd, actionAt).some((line) => line.trim() !== "");
  const stepsHtml =
    labeled.length === 0
      ? ""
      : `<ol class="doc-prompt-steps">${labeled
          .map(
            (step, stepIndex) =>
              `<li class="doc-prompt-step"><span class="doc-prompt-num" aria-hidden="true">${stepIndex + 1}</span><span>${formatPromptInline(step.label)}</span></li>`,
          )
          .join("")}</ol>`;
  const hint =
    hasHiddenContract || shortened ? "The copied prompt keeps the full contract." : "";
  const hintHtml = hint ? `<p class="doc-prompt-hint">${escapeHtml(hint)}</p>` : "";
  const leadHtml = lead ? `<p class="doc-prompt-lead">${formatPromptInline(lead)}</p>` : "";
  return {
    outlineHtml: `<div class="doc-prompt-outline">${leadHtml}${stepsHtml}${hintHtml}</div>`,
    shortened,
  };
}

function cardIconSvg(icon: string | null): string {
  switch (icon) {
    case "spark":
      return `<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M8 1.75 9.2 5.3l3.55 1.2L9.2 7.7 8 11.25 6.8 7.7 3.25 6.5 6.8 5.3 8 1.75ZM12.5 10.5l.6 1.7 1.65.55-1.65.55-.6 1.7-.6-1.7-1.65-.55 1.65-.55.6-1.7Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/></svg>`;
    case "book":
      return `<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M2.5 3.25h4.25a1.75 1.75 0 0 1 1.75 1.75v8.25a1.25 1.25 0 0 0-1.25-1.25H2.5V3.25Zm11 0H9.25A1.75 1.75 0 0 0 7.5 5v8.25A1.25 1.25 0 0 1 8.75 12h4.75V3.25Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/></svg>`;
    case "code":
      return `<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M5.25 4.75 2 8l3.25 3.25M10.75 4.75 14 8l-3.25 3.25M9 3.5l-2 9" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    case "globe":
      return `<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M2.75 8h10.5M8 2.5a8.5 8.5 0 0 1 0 11M8 2.5a8.5 8.5 0 0 0 0 11" fill="none" stroke="currentColor" stroke-width="1.3"/></svg>`;
    case "terminal":
      return `<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><rect x="2" y="2.75" width="12" height="10.5" rx="1.75" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="m4.75 6 2 2-2 2M8.25 10h3" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    case "shield":
      return `<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M8 2 3 4.1v3.7c0 3.15 2.13 5.5 5 6.2 2.87-.7 5-3.05 5-6.2V4.1L8 2Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/><path d="m5.8 8 1.55 1.55L10.35 6.5" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    case "server":
      return `<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><rect x="2.25" y="2.5" width="11.5" height="4.25" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.35"/><rect x="2.25" y="9.25" width="11.5" height="4.25" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.35"/><circle cx="4.75" cy="4.625" r="0.7" fill="currentColor"/><circle cx="4.75" cy="11.375" r="0.7" fill="currentColor"/></svg>`;
    case "layers":
      return `<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M8 2.25 2.25 5.25 8 8.25l5.75-3L8 2.25ZM2.25 8l5.75 3 5.75-3M2.25 10.75l5.75 3 5.75-3" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    default:
      return `<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M3.25 8h9.5M8.75 4 12.75 8l-4 4" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  }
}

function calloutIconSvg(kind: string): string {
  switch (kind) {
    case "tip":
      return `<svg class="doc-callout-icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M6 11.75h4M6.5 13.75h3M5.25 9.25c-.78-.7-1.25-1.66-1.25-2.75a4 4 0 1 1 8 0c0 1.09-.47 2.05-1.25 2.75-.45.4-.75.92-.82 1.5H6.07c-.07-.58-.37-1.1-.82-1.5Z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    case "warning":
      return `<svg class="doc-callout-icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M8 2.25 1.85 13.25h12.3L8 2.25Z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M8 6.25v3.25M8 11.5v.25" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>`;
    case "caution":
      return `<svg class="doc-callout-icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M8 2 2.75 4.25v3.6c0 3.1 2.2 5.45 5.25 6.15 3.05-.7 5.25-3.05 5.25-6.15v-3.6L8 2Z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M8 5.5v3.25M8 10.75v.25" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>`;
    default:
      return `<svg class="doc-callout-icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><circle cx="8" cy="8" r="5.75" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 7.25v4M8 5.1v.2" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>`;
  }
}

function renderDiagramHtml(kind: string, title: string | null): string {
  const heading = title ? `<div class="doc-diagram-head"><span class="doc-diagram-eyebrow">Architecture</span><strong class="doc-diagram-title">${escapeHtml(title)}</strong></div>` : "";

  if (kind === "architecture-v1") {
    return (
      `<figure class="doc-diagram doc-diagram-flow" role="img" aria-label="Wormhole v1 request flow from visitor browser through your backend and the Wormhole C++20 server to the target website">` +
      heading +
      `<div class="doc-flow-grid">` +
      `<div class="doc-flow-node">` +
      `<div class="doc-flow-heading"><span class="doc-flow-step">Browser</span>` +
      `<strong class="doc-flow-name">Visitor &amp; &lt;WormholeFrame&gt;</strong></div>` +
      `<div class="doc-flow-detail"><p class="doc-flow-desc">Receives only <code>iframeUrl</code>. Never sees <code>whk_...</code> or target cookies.</p>` +
      `<span class="doc-flow-pill">Origin-isolated iframe</span></div>` +
      `</div>` +
      `<div class="doc-flow-arrow" aria-hidden="true"><span>↓</span><small>Load page</small></div>` +
      `<div class="doc-flow-node is-accent">` +
      `<div class="doc-flow-heading"><span class="doc-flow-step">Your Server · Secret Boundary</span>` +
      `<strong class="doc-flow-name">Backend / Serverless</strong></div>` +
      `<div class="doc-flow-detail"><p class="doc-flow-desc">Holds <code>WORMHOLE_API_SECRET</code>, persists <code>usr_...</code>, mints 1h tokens.</p>` +
      `<span class="doc-flow-pill">POST /v1/users · /v1/sessions</span></div>` +
      `</div>` +
      `<div class="doc-flow-arrow" aria-hidden="true"><span>⇅</span><small>Bearer whk_...</small></div>` +
      `<div class="doc-flow-node is-chrome">` +
      `<div class="doc-flow-heading"><span class="doc-flow-step">Hot Path · C++20 + SQLite</span>` +
      `<strong class="doc-flow-name">Wormhole Server</strong></div>` +
      `<div class="doc-flow-detail"><p class="doc-flow-desc">Budget &amp; inflight gate, SSRF guard, cookie jar, HTML/CSS rewriter.</p>` +
      `<span class="doc-flow-pill">/p/&lt;token&gt;/...</span></div>` +
      `</div>` +
      `<div class="doc-flow-arrow" aria-hidden="true"><span>⇅</span><small>TLS + SNI</small></div>` +
      `<div class="doc-flow-node">` +
      `<div class="doc-flow-heading"><span class="doc-flow-step">Public Web</span>` +
      `<strong class="doc-flow-name">Target Website</strong></div>` +
      `<div class="doc-flow-detail"><p class="doc-flow-desc">Receives pinned public IP fetch with per-user jar cookies only.</p>` +
      `<span class="doc-flow-pill">http / https</span></div>` +
      `</div>` +
      `</div>` +
      `<div class="doc-diagram-foot">` +
      `<span><strong>Trust boundary:</strong> <code>whk_...</code> stays server-only</span>` +
      `<span><strong>Billing unit:</strong> upstream req + resp body bytes</span>` +
      `<span><strong>Scope:</strong> HTML &amp; CSS rewritten</span>` +
      `</div>` +
      `</figure>`
    );
  }

  if (kind === "static-serverless") {
    return (
      `<figure class="doc-diagram" role="img" aria-label="Static site serverless session minting flow">` +
      heading +
      `<div class="doc-pipeline">` +
      `<div class="doc-pipe-stage"><span class="doc-pipe-num">1</span><div><strong>Static HTML / JS Page</strong><p>Hosted on GitHub Pages, Cloudflare, Netlify, or S3. Calls <code>POST /api/wormhole-session</code> with zero secrets in client code.</p></div></div>` +
      `<div class="doc-pipe-stage is-accent"><span class="doc-pipe-num">2</span><div><strong>Tiny Serverless Function</strong><p>Checks <code>Origin</code>, reads/sets <code>HttpOnly</code> <code>wh_end_user</code> cookie, and calls Wormhole with <code>WORMHOLE_API_SECRET</code>.</p></div></div>` +
      `<div class="doc-pipe-stage"><span class="doc-pipe-num">3</span><div><strong>Wormhole API Origin</strong><p>Creates <code>usr_...</code> once, mints short-lived <code>iframeUrl</code>, and returns JSON with <code>Cache-Control: no-store</code>.</p></div></div>` +
      `<div class="doc-pipe-stage"><span class="doc-pipe-num">4</span><div><strong>Mounted &lt;iframe&gt;</strong><p>Static page sets <code>iframe.src = session.iframeUrl</code> inside a sized container on Wormhole’s isolated origin.</p></div></div>` +
      `</div>` +
      `</figure>`
    );
  }

  if (kind === "custom-domain-modes") {
    return (
      `<figure class="doc-diagram" role="img" aria-label="Comparison of Same-domain path rewrite vs Dedicated subdomain custom-domain modes">` +
      heading +
      `<div class="doc-compare-grid">` +
      `<div class="doc-compare-card">` +
      `<div class="doc-compare-head"><span class="doc-compare-mode">Mode 1</span><span class="doc-compare-badge">Strongest DNS/IP stealth</span></div>` +
      `<strong class="doc-compare-title">Same-domain path rewrite</strong>` +
      `<code class="doc-compare-url">https://embedder.com/portal/p/&lt;tok&gt;/e/&lt;b64&gt;</code>` +
      `<ul class="doc-compare-list">` +
      `<li>Visitor connects only to <code>embedder.com</code>’s existing IP.</li>` +
      `<li>Requires Vercel, Netlify, Cloudflare, Nginx, or Caddy rewrite rule.</li>` +
      `<li>Shares origin with <code>embedder.com</code> — isolate with iframe sandboxing.</li>` +
      `</ul>` +
      `</div>` +
      `<div class="doc-compare-card is-isolated">` +
      `<div class="doc-compare-head"><span class="doc-compare-mode">Mode 2</span><span class="doc-compare-badge is-ok">Origin-isolated · v2 ready</span></div>` +
      `<strong class="doc-compare-title">Dedicated CNAME subdomain</strong>` +
      `<code class="doc-compare-url">https://browse.embedder.com/frame/?token=&lt;tok&gt;</code>` +
      `<ul class="doc-compare-list">` +
      `<li>Works everywhere, including pure static hosts like GitHub Pages.</li>` +
      `<li>Preserves strict origin isolation from your main app’s cookies.</li>` +
      `<li>Supports Caddy <code>on_demand_tls</code> and future WebSockets / v2 tunnel.</li>` +
      `</ul>` +
      `</div>` +
      `</div>` +
      `</figure>`
    );
  }

  if (kind === "metering-pipeline") {
    return (
      `<figure class="doc-diagram" role="img" aria-label="Wormhole per-request metering, SSRF guard, and cookie jar pipeline">` +
      heading +
      `<div class="doc-meter-formula"><code>billed_bytes</code> = <span>upstream_request_body_bytes</span> + <span>upstream_response_body_bytes_received</span> <small>(headers &amp; URL length excluded)</small></div>` +
      `<div class="doc-pipeline doc-pipeline-3">` +
      `<div class="doc-pipe-stage"><span class="doc-pipe-num">1</span><div><strong>Decode &amp; Host Check</strong><p>Verify 256-bit hashed token and match request <code>Host</code> against embedder’s expected origin.</p></div></div>` +
      `<div class="doc-pipe-stage"><span class="doc-pipe-num">2</span><div><strong>Pre-Fetch Gate</strong><p>Require user <code>remaining &gt; 0</code> and embedder <code>balance &gt; 0</code> (or <code>unlimited</code>); else <code>403</code>.</p></div></div>` +
      `<div class="doc-pipe-stage"><span class="doc-pipe-num">3</span><div><strong>In-Flight Slot</strong><p>Acquire 1 of <code>--inflight</code> (default <code>16</code>) per-session slots; excess gets <code>503 busy</code>.</p></div></div>` +
      `<div class="doc-pipe-stage is-accent"><span class="doc-pipe-num">4</span><div><strong>SSRF Guard &amp; Pin IP</strong><p>Resolve host, reject loopback/private/link-local IPs, and dial the pinned public IP.</p></div></div>` +
      `<div class="doc-pipe-stage"><span class="doc-pipe-num">5</span><div><strong>Cookie Jar &amp; Rewrite</strong><p>Attach per-user cookies, strip <code>Set-Cookie</code>, rewrite HTML/CSS or <code>Location</code>.</p></div></div>` +
      `<div class="doc-pipe-stage"><span class="doc-pipe-num">6</span><div><strong>Atomic Commit</strong><p>Debit user &amp; embedder in one SQLite WAL / Postgres transaction floored at <code>0</code>.</p></div></div>` +
      `</div>` +
      `</figure>`
    );
  }

  return "";
}

function enhanceRenderedDocHtml(html: string): string {
  let out = html;

  // 1. Wrap Markdown tables in a horizontal-scroll card container so narrow tables fill 100% width cleanly.
  out = out.replace(/<table>([\s\S]*?)<\/table>/g, '<div class="doc-table-wrap"><table>$1</table></div>');

  // 2. Add crisp semantic SVG icons to callout titles.
  out = out.replace(
    /<aside class="doc-callout doc-callout-(info|tip|warning|caution)" role="note"><p class="doc-callout-title">([\s\S]*?)<\/p>/g,
    (_m, kind: string, titleHtml: string) =>
      `<aside class="doc-callout doc-callout-${kind}" role="note"><p class="doc-callout-title">${calloutIconSvg(kind)}<span>${titleHtml}</span></p>`,
  );

  // 3. Style HTTP method prefixes inside API reference <h2><code>METHOD /path</code></h2> headings.
  out = out.replace(
    /<h2 id="([^"]+)"><code>((?:GET|POST|PUT|PATCH|DELETE|HEAD)(?:\s*\|\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD))*)\s+([^<]+)<\/code>(.*?)<\/h2>/g,
    (_m, id: string, methodsRaw: string, routePath: string, rest: string) => {
      const methods = methodsRaw
        .split("|")
        .map((m) => m.trim())
        .filter(Boolean)
        .map((m) => `<span class="doc-method doc-method-${m.toLowerCase()}">${m}</span>`)
        .join('<span class="doc-method-sep" aria-hidden="true">/</span>');
      return `<h2 id="${id}" class="doc-endpoint-heading"><span class="doc-endpoint-methods">${methods}</span><code class="doc-endpoint-path">${routePath}</code>${rest}</h2>`;
    },
  );

  // 4. Add hover-reveal anchor links to h2 and h3 headings.
  out = out.replace(
    /<h([23])([^>]*)id="([^"]+)"([^>]*)>([\s\S]*?)<\/h\1>/g,
    (_m, level: string, before: string, id: string, after: string, inner: string) =>
      `<h${level}${before}id="${id}"${after}>${inner}<a class="doc-heading-anchor" href="#${id}" aria-label="Direct link to section">#</a></h${level}>`,
  );

  // 5. Enhance HTTP status codes and status labels in table cells.
  out = out.replace(
    /<tr>\s*<td><code>(2\d\d|2xx|3\d\d|3xx|4\d\d|4xx|5\d\d|5xx)<\/code><\/td>/g,
    (_m, code: string) => {
      const tone = code.startsWith("2")
        ? "is-ok"
        : code.startsWith("3")
          ? "is-info"
          : code.startsWith("4")
            ? "is-warn"
            : "is-bad";
      return `<tr><td><code class="doc-status-code ${tone}">${code}</code></td>`;
    },
  );

  out = out.replace(
    /<td><strong>Live([^<]*)<\/strong><\/td>/g,
    (_m, suffix: string) => `<td><span class="doc-status-pill is-ok">Live${suffix}</span></td>`,
  );
  out = out.replace(
    /<td><strong>Unmounted \(<code>404<\/code>\) — v2<\/strong><\/td>/g,
    '<td><span class="doc-status-pill is-neutral">Unmounted (404) · v2</span></td>',
  );
  out = out.replace(
    /<td><strong>Planned — v2<\/strong><\/td>/g,
    '<td><span class="doc-status-pill is-info">Planned · v2</span></td>',
  );

  return out;
}

/**
 * Expands custom Wormhole doc directives into semantic HTML containers and
 * replaces them with single-line HTML comment placeholders while the
 * surrounding Markdown runs through unified/remark/Shiki. Restoring the blocks
 * after Markdown parsing prevents blank lines inside `:::prompt`, `::::tabs`,
 * `::::cards`, `::::steps`, `:::diagram`, or callout blocks from terminating
 * CommonMark HTML blocks and corrupting rendered content.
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

    // 2. Card grid: ::::cards ... :::card title="..." href="..." tag="..." icon="..." ... ::: ... ::::
    if (line.trim() === "::::cards") {
      i += 1;
      const cards: Array<{
        title: string;
        href: string | null;
        tag: string | null;
        icon: string | null;
        body: string;
      }> = [];
      let currentMeta: {
        title: string;
        href: string | null;
        tag: string | null;
        icon: string | null;
      } | null = null;
      let currentBody: string[] = [];

      while (i < lines.length && lines[i].trim() !== "::::") {
        const cardMatch = lines[i].match(/^:::card\s*(.*)$/);
        if (cardMatch) {
          if (currentMeta !== null) {
            cards.push({ ...currentMeta, body: currentBody.join("\n").trim() });
          }
          const attrs = cardMatch[1];
          currentMeta = {
            title: getDirectiveAttr(attrs, "title") || "Guide",
            href: getDirectiveAttr(attrs, "href"),
            tag: getDirectiveAttr(attrs, "tag"),
            icon: getDirectiveAttr(attrs, "icon"),
          };
          currentBody = [];
          i += 1;
          continue;
        }
        if (lines[i].trim() === ":::" && currentMeta !== null) {
          cards.push({ ...currentMeta, body: currentBody.join("\n").trim() });
          currentMeta = null;
          currentBody = [];
          i += 1;
          continue;
        }
        if (currentMeta !== null) {
          currentBody.push(lines[i]);
        }
        i += 1;
      }
      if (currentMeta !== null) {
        cards.push({ ...currentMeta, body: currentBody.join("\n").trim() });
      }
      if (i < lines.length && lines[i].trim() === "::::") {
        i += 1;
      }

      const renderedCards = await Promise.all(
        cards.map(async (card) => {
          const bodyHtml = card.body ? await renderMarkdownWithDirectives(card.body, state) : "";
          const tagHtml = card.tag ? `<span class="doc-card-tag">${escapeHtml(card.tag)}</span>` : "";
          const inner =
            `<div class="doc-card-top">` +
            `<span class="doc-card-icon">${cardIconSvg(card.icon)}</span>` +
            `<div class="doc-card-titles"><strong class="doc-card-title">${escapeHtml(card.title)}</strong>${tagHtml}</div>` +
            (card.href ? `<span class="doc-card-arrow" aria-hidden="true">→</span>` : "") +
            `</div>` +
            (bodyHtml ? `<div class="doc-card-body">${bodyHtml}</div>` : "");
          if (card.href) {
            return `<a class="doc-card" href="${escapeHtml(card.href)}">${inner}</a>`;
          }
          return `<div class="doc-card">${inner}</div>`;
        }),
      );

      pushBlock(`<div class="doc-cards">${renderedCards.join("")}</div>`);
      continue;
    }

    // 3. Numbered steps timeline: ::::steps ... :::step title="..." ... ::: ... ::::
    if (line.trim() === "::::steps") {
      i += 1;
      const steps: Array<{ title: string; body: string }> = [];
      let currentTitle: string | null = null;
      let currentBody: string[] = [];

      while (i < lines.length && lines[i].trim() !== "::::") {
        const stepMatch = lines[i].match(/^:::step\s*(.*)$/);
        if (stepMatch) {
          if (currentTitle !== null) {
            steps.push({ title: currentTitle, body: currentBody.join("\n").trim() });
          }
          currentTitle = getDirectiveAttr(stepMatch[1], "title") || "Step";
          currentBody = [];
          i += 1;
          continue;
        }
        if (lines[i].trim() === ":::" && currentTitle !== null) {
          steps.push({ title: currentTitle, body: currentBody.join("\n").trim() });
          currentTitle = null;
          currentBody = [];
          i += 1;
          continue;
        }
        if (currentTitle !== null) {
          currentBody.push(lines[i]);
        }
        i += 1;
      }
      if (currentTitle !== null) {
        steps.push({ title: currentTitle, body: currentBody.join("\n").trim() });
      }
      if (i < lines.length && lines[i].trim() === "::::") {
        i += 1;
      }

      const renderedSteps = await Promise.all(
        steps.map(async (step, idx) => {
          const bodyHtml = await renderMarkdownWithDirectives(step.body, state);
          return (
            `<li class="doc-step">` +
            `<span class="doc-step-num" aria-hidden="true">${idx + 1}</span>` +
            `<div class="doc-step-content">` +
            `<strong class="doc-step-title">${escapeHtml(step.title)}</strong>` +
            `<div class="doc-step-body">${bodyHtml}</div>` +
            `</div>` +
            `</li>`
          );
        }),
      );

      pushBlock(`<ol class="doc-steps">${renderedSteps.join("")}</ol>`);
      continue;
    }

    // 4. Visual diagram block: :::diagram kind="..." title="..." ... :::
    const diagramMatch = line.match(/^:::diagram\s*(.*)$/);
    if (diagramMatch) {
      const attrs = diagramMatch[1];
      const kind = getDirectiveAttr(attrs, "kind") || "";
      const title = getDirectiveAttr(attrs, "title");
      i += 1;
      const fallbackLines: string[] = [];
      while (i < lines.length && lines[i].trim() !== ":::") {
        fallbackLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length && lines[i].trim() === ":::") {
        i += 1;
      }
      const diagramHtml = renderDiagramHtml(kind, title);
      if (diagramHtml) {
        pushBlock(diagramHtml);
      } else {
        const fallback = fallbackLines.join("\n").trim();
        if (fallback) {
          pushBlock(await renderMarkdownWithDirectives(fallback, state));
        }
      }
      continue;
    }

    // 5. Agent prompt block: :::prompt title="..." agents="..."
    const promptMatch = line.match(/^:::prompt\s*(.*)$/);
    if (promptMatch) {
      const attrs = promptMatch[1];
      const title = getDirectiveAttr(attrs, "title") || "Agent prompt";
      const agents = getDirectiveAttr(attrs, "agents") || "Coding agents";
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
      const agentPills = agents
        .split("·")
        .map((a) => a.trim())
        .filter(Boolean)
        .map((a) => `<span class="doc-prompt-agent-chip">${escapeHtml(a)}</span>`)
        .join("");
      const { outlineHtml } = renderPromptOutline(promptText);

      pushBlock(
        `<section class="doc-prompt" data-doc-prompt="true">` +
          `<div class="doc-prompt-head">` +
          `<div class="doc-prompt-meta">` +
          `<span class="doc-prompt-badge">${cardIconSvg("spark")}<span>Agent prompt</span></span>` +
          `<strong class="doc-prompt-title">${escapeHtml(title)}</strong>` +
          `<div class="doc-prompt-agents">${agentPills}</div>` +
          `</div>` +
          `<button type="button" class="doc-copy-btn" data-copy-prompt="true">Copy prompt</button>` +
          `</div>` +
          outlineHtml +
          `<pre class="doc-prompt-body doc-prompt-source" aria-hidden="true"><code>${escapeHtml(promptText)}</code></pre>` +
          `</section>`,
      );
      continue;
    }

    // 6. Callout block: :::warning|info|tip|caution Optional Title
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

  const rawHtml = await renderMarkdownWithDirectives(parsed.content);
  const headings = extractHeadings(rawHtml);
  const html = enhanceRenderedDocHtml(rawHtml);
  const words = parsed.content
    .replace(/^:::+.*$/gm, " ")
    .trim()
    .split(/\s+/)
    .filter(Boolean).length;
  const readingMinutes = Math.max(1, Math.round(words / 210));

  return {
    slug,
    href: entry.item.href,
    section: entry.section,
    title: frontmatter.title || entry.item.title,
    description: frontmatter.description || "",
    eyebrow: frontmatter.eyebrow || entry.section,
    badge: frontmatter.badge || entry.item.badge,
    readingMinutes,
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
    "> Wormhole is a hosted C++20 web proxy for site operators with a v2 encrypted byte tunnel, browser-side TLS/HTML/CSS/JS/WASM rewriting, proxied WebSockets, custom domains, Operator Trial (10 min / 40 MB), and x402 billing ($12 / 200 GB, $0.03 / GB overage). Embedders create end users (`POST /v1/users`), mint short-lived browse sessions (`POST /v1/sessions`), and render `<WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />`.",
    "",
    "## When to Use Wormhole",
    "",
    "Reach for Wormhole when a user or codebase needs one of these specific jobs:",
    "",
    "- **Embed third-party websites inside an iframe safely**: Render public `http` or `https` pages inside a site or app via `<WormholeFrame>` on Wormhole's isolated origin (or a verified custom domain) so proxied pages cannot read your site's cookies or `localStorage`.",
    "- **Use v2 browser-side TLS, JS rewriting & proxied WebSockets without building a proxy engine**: Default `/frame/?token=<token>` sessions run an encrypted byte tunnel (`/t/<token>/...`) with browser-side TLS 1.2/1.3, HTML/CSS/JS/WASM rewriting, proxied `ws://`/`wss://` WebSockets (`web/ws-client.js`), and browser-side cookies, falling back cleanly to server-side v1 (`/p/*`) when needed.",
    "- **Delegate SSRF defense and atomic byte metering**: Wormhole validates target hosts and redirects against private/loopback/link-local IP ranges (with pinned DNS IP dialing) and meters request + response bytes atomically against user and embedder budgets.",
    "- **Provision browse sessions from any backend or script**: Authenticate server-side with `WORMHOLE_API_SECRET` (`whk_...`) against `https://wormhole-api.internetbowser.com`, call `POST /v1/users` then `POST /v1/sessions`, and pass only `iframeUrl` to the frontend—or use the `wormhole` CLI (`wormhole status`, `wormhole users create`, `wormhole sessions create`).",
    "- **Self-host a single-binary C++20 web proxy**: Deploy `server/src/http/wormhole` with SQLite WAL or PostgreSQL and `wormhole-lb`.",
    "",
    "When **not** to use Wormhole today:",
    "",
    "- Do not expect target sites inside Wormhole to share your visitor's outer browser cookies (OAuth and site cookies stay isolated in the browse session's own cookie jar).",
    "- Do not use Wormhole for headless browser scraping or automated DOM extraction (it is a human-facing iframe proxy).",
    "- Do not place operator x402 billing (`POST /v1/topup`) or `WORMHOLE_API_SECRET` in visitor-facing bundles (operators top up in `/dashboard` or server scripts; end users never pay).",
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
    "- [Wormhole API Documentation](https://wormhole.internetbowser.com/docs): Main developer documentation and v2/v1 scope.",
    "- [Wormhole HTTP API Reference](https://wormhole.internetbowser.com/docs/api): Exact `/v1/users`, `/v1/sessions`, `/v1/topup`, `/t/{token}/{hostPort}`, `/p/{token}/{targetUrl}`, and `/status` contracts.",
    "- [Product Feedback](https://wormhole.internetbowser.com/docs/feedback): Public feedback form, HTTP request fields, MCP setup, and admin triage.",
    "- [Wormhole CLI](https://wormhole.internetbowser.com/cli): Official CLI (`@internetbowser/wormhole-cli`, run from repo checkout; not currently published on npm) for status, users, sessions, proxy URLs, and cluster VMs.",
    "- [Wormhole SDK & React Embed](https://wormhole.internetbowser.com/sdk): `<WormholeFrame>` React/TypeScript component and vanilla DOM embed guide (copy from `web/embed/` or `web/react/`; `@wormhole/embed` is not published on npm).",
    "- [Agent Instructions](https://wormhole.internetbowser.com/agent-instructions.md): Dedicated when-to-use and integration rules for coding agents.",
    "- [GitHub Organization (InternetBowser670)](https://github.com/InternetBowser670): Official GitHub organization.",
    "- [Wormhole GitHub Repository](https://github.com/InternetBowser670/wormhole): Source code for the C++20 proxy, CLI, React SDK, and site.",
    "- [Terms](https://wormhole.internetbowser.com/terms): Rules for the hosted service.",
    "- [Privacy](https://wormhole.internetbowser.com/privacy): What the hosted service stores about embedders, end users, and visitors.",
    "- [Report abuse](https://wormhole.internetbowser.com/abuse): How to report harmful use and how a session is stopped.",
    "- Support: [internetbowsergd@gmail.com](mailto:internetbowsergd@gmail.com) for direct integration and account support.",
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
    "CLI: https://wormhole.internetbowser.com/cli (repo checkout; not currently published on npm)",
    "SDK: https://wormhole.internetbowser.com/sdk (copy from web/embed/ or web/react/; not published on npm)",
    "Agent Instructions: https://wormhole.internetbowser.com/agent-instructions.md",
    "OpenAPI: https://wormhole.internetbowser.com/openapi.json",
    "API Catalog: https://wormhole.internetbowser.com/.well-known/api-catalog",
    "GitHub: https://github.com/InternetBowser670/wormhole",
    "Status: v2 release (with v1 /p/* fallback). Operator Trial (10 min / 40 MB) + x402 v2 billing ($12 / 200 GB, $0.03 / GB overage via POST /v1/topup).",
    "Terms: https://wormhole.internetbowser.com/terms",
    "Privacy: https://wormhole.internetbowser.com/privacy",
    "Abuse: https://wormhole.internetbowser.com/abuse",
    "Support: internetbowsergd@gmail.com",
    "",
    "## When to Use Wormhole",
    "",
    "- Use Wormhole when embedding third-party http/https pages inside an isolated iframe (`<WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />`) with the v2 encrypted byte tunnel (`/t/<token>/...`), browser-side TLS 1.2/1.3, HTML/CSS/JS/WASM rewriting, proxied `ws://`/`wss://` WebSockets, SSRF protection (pinned DNS IPs), per-user cookie jars, and atomic byte metering (plus v1 `/p/*` fallback).",
    "- Call `POST /v1/users` then `POST /v1/sessions` from your backend using `Authorization: Bearer <WORMHOLE_API_SECRET>`, or script with `wormhole` CLI (`cli/bin/wormhole.mjs`).",
    "- Google Accounts opens in a separate browser tab. Browser cookies do not transfer to the embedded frame.",
    "- Avoid headless DOM scraping. Keep `WORMHOLE_API_SECRET` and x402 `POST /v1/topup` signing out of visitor-facing bundles.",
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
