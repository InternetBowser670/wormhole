import { DOC_SLUGS } from "@/lib/docs-nav";

export type PreferredAgentFormat = "markdown" | "json" | "html";

export type AcceptRange = {
  type: string;
  q: number;
  index: number;
};

const STATIC_PAGES = new Set([
  "/",
  "/docs",
  "/cli",
  "/sdk",
  "/dashboard",
  "/demo",
  "/status",
  "/changelog",
  "/admin",
  "/terms",
  "/privacy",
  "/abuse",
  "/abuse/ready",
  "/feedback",
]);

const KNOWN_DOC_SLUGS = new Set(DOC_SLUGS);

const BYPASS_PREFIXES = ["/_next/", "/api/", "/v1/", "/.well-known/"];

const BYPASS_EXACT = new Set([
  "/api",
  "/v1",
  "/openapi.json",
  "/llms.txt",
  "/llms-full.txt",
  "/agent-instructions.md",
  "/sitemap.xml",
  "/robots.txt",
  "/icon.svg",
  "/favicon.ico",
]);

const STATIC_EXT_RE =
  /\.(?:js|mjs|cjs|css|map|svg|png|jpe?g|gif|webp|avif|ico|woff2?|ttf|eot|txt|xml|json)$/i;

export function normalizePathname(pathname: string): string {
  if (!pathname) return "/";
  const collapsed = pathname.replace(/\/{2,}/g, "/");
  if (collapsed === "/") return "/";
  return collapsed.endsWith("/") ? collapsed.slice(0, -1) : collapsed;
}

export function shouldBypassNegotiation(pathname: string): boolean {
  const normalized = normalizePathname(pathname);
  if (BYPASS_EXACT.has(normalized)) return true;
  if (BYPASS_PREFIXES.some((prefix) => normalized.startsWith(prefix))) return true;
  if (STATIC_EXT_RE.test(normalized)) return true;
  return false;
}

export function isKnownSitePage(pathname: string): boolean {
  const normalized = normalizePathname(pathname);
  if (STATIC_PAGES.has(normalized)) return true;
  if (normalized.startsWith("/docs/")) {
    const slug = normalized.slice("/docs/".length);
    return !slug.includes("/") && KNOWN_DOC_SLUGS.has(slug);
  }
  return false;
}

export function parseAcceptHeader(header: string | null): AcceptRange[] {
  if (!header) return [];
  const ranges: AcceptRange[] = [];
  const parts = header.split(",");
  for (let i = 0; i < parts.length; i++) {
    const raw = parts[i].trim();
    if (!raw) continue;
    const segments = raw.split(";").map((s) => s.trim());
    const mediaType = segments[0].toLowerCase();
    if (!mediaType || !mediaType.includes("/")) continue;
    let q = 1;
    for (let j = 1; j < segments.length; j++) {
      const param = segments[j];
      const eq = param.indexOf("=");
      if (eq === -1) continue;
      const key = param.slice(0, eq).trim().toLowerCase();
      if (key === "q") {
        const parsed = Number.parseFloat(param.slice(eq + 1).trim());
        if (!Number.isNaN(parsed)) {
          q = Math.max(0, Math.min(1, parsed));
        }
      }
    }
    ranges.push({ type: mediaType, q, index: i });
  }
  return ranges;
}

function bestMatch(
  ranges: readonly AcceptRange[],
  types: readonly string[],
): { q: number; index: number } | null {
  let best: { q: number; index: number } | null = null;
  for (const range of ranges) {
    if (!types.includes(range.type)) continue;
    if (range.q <= 0) {
      if (best === null) {
        best = { q: 0, index: range.index };
      }
      continue;
    }
    if (best === null || range.q > best.q) {
      best = { q: range.q, index: range.index };
    }
  }
  return best;
}

function beats(
  candidate: { q: number; index: number } | null,
  other: { q: number; index: number } | null,
): boolean {
  if (!candidate || candidate.q <= 0) return false;
  if (!other || other.q <= 0) return true;
  if (candidate.q > other.q) return true;
  if (candidate.q === other.q && candidate.index < other.index) return true;
  return false;
}

export function preferredAgentFormat(
  acceptHeader: string | null,
): PreferredAgentFormat {
  const ranges = parseAcceptHeader(acceptHeader);
  if (ranges.length === 0) return "html";

  const md = bestMatch(ranges, ["text/markdown", "text/x-markdown"]);
  const html = bestMatch(ranges, ["text/html", "application/xhtml+xml"]);
  const json = bestMatch(ranges, ["application/json", "application/problem+json"]);

  if (md && md.q > 0 && beats(md, html) && (json === null || md.q >= json.q)) {
    return "markdown";
  }

  if (json && json.q > 0 && beats(json, html) && beats(json, md)) {
    return "json";
  }

  return "html";
}

export function appendVaryAccept(existingVary: string | null): string {
  if (!existingVary || !existingVary.trim()) return "Accept";
  const tokens = existingVary
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean);
  if (tokens.some((token) => token.toLowerCase() === "accept")) {
    return tokens.join(", ");
  }
  return [...tokens, "Accept"].join(", ");
}
