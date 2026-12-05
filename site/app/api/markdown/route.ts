import { methodNotAllowedResponse } from "@/lib/api-error";
import { normalizePathname } from "@/lib/agent-negotiation";
import { renderPageMarkdown } from "@/lib/markdown-pages";

const DISCOVERY_LINK_HEADER = [
  '</openapi.json>; rel="service-desc"; type="application/openapi+json"',
  '</.well-known/api-catalog>; rel="api-catalog"; type="application/linkset+json"',
  '</llms.txt>; rel="describedby"; type="text/plain"',
].join(", ");

async function handle(request: Request, headOnly: boolean) {
  const url = new URL(request.url);
  const rawPath = url.searchParams.get("path") ?? "/";
  const normalized = normalizePathname(rawPath);
  const rendered = await renderPageMarkdown(normalized);

  const headers = new Headers({
    "Content-Type": "text/markdown; charset=utf-8",
    Vary: "Accept",
    "Cache-Control": rendered.cacheControl,
  });

  if (normalized === "/") {
    headers.set("Link", DISCOVERY_LINK_HEADER);
  }

  return new Response(headOnly ? null : rendered.markdown, {
    status: rendered.status,
    headers,
  });
}

export function GET(request: Request) {
  return handle(request, false);
}

export function HEAD(request: Request) {
  return handle(request, true);
}

export function POST() {
  return methodNotAllowedResponse("POST", "/api/markdown", ["GET", "HEAD"]);
}

export function PUT() {
  return methodNotAllowedResponse("PUT", "/api/markdown", ["GET", "HEAD"]);
}

export function PATCH() {
  return methodNotAllowedResponse("PATCH", "/api/markdown", ["GET", "HEAD"]);
}

export function DELETE() {
  return methodNotAllowedResponse("DELETE", "/api/markdown", ["GET", "HEAD"]);
}
