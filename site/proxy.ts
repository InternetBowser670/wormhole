import { NextResponse, type NextRequest } from "next/server";
import { notFoundApiResponse } from "@/lib/api-error";
import {
  appendVaryAccept,
  isKnownSitePage,
  normalizePathname,
  preferredAgentFormat,
  shouldBypassNegotiation,
} from "@/lib/agent-negotiation";

export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;

  if (shouldBypassNegotiation(pathname)) {
    return NextResponse.next();
  }

  // Never intercept Next.js internal RSC / prefetch / server-action requests.
  if (
    request.headers.has("rsc") ||
    request.headers.has("next-router-prefetch") ||
    request.headers.has("next-router-segment-prefetch") ||
    request.headers.has("next-action")
  ) {
    return NextResponse.next();
  }

  const method = request.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    return NextResponse.next();
  }

  const format = preferredAgentFormat(request.headers.get("accept"));
  const normalizedPath = normalizePathname(pathname);

  if (format === "markdown") {
    const rewriteUrl = request.nextUrl.clone();
    rewriteUrl.pathname = "/api/markdown";
    rewriteUrl.search = `?path=${encodeURIComponent(normalizedPath)}`;
    return NextResponse.rewrite(rewriteUrl);
  }

  if (format === "json" && !isKnownSitePage(normalizedPath)) {
    return notFoundApiResponse(
      normalizedPath,
      "This route does not exist. Inspect https://wormhole.internetbowser.com/openapi.json for API endpoints, or send Accept: text/markdown for a Markdown error guide.",
      { Vary: "Accept" },
      method === "HEAD",
    );
  }

  if (normalizedPath.startsWith("/docs/") && !isKnownSitePage(normalizedPath)) {
    const notFoundUrl = request.nextUrl.clone();
    notFoundUrl.pathname = "/_not-found";
    notFoundUrl.search = "";
    return NextResponse.rewrite(notFoundUrl, {
      status: 404,
      headers: { Vary: "Accept" },
    });
  }

  const response = NextResponse.next();
  response.headers.set("Vary", appendVaryAccept(response.headers.get("Vary")));
  return response;
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon\\.ico|icon\\.svg).*)",
  ],
};
