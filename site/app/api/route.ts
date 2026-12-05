import { methodNotAllowedResponse, OPENAPI_URL, SITE_ORIGIN } from "@/lib/api-error";
import { backendOrigin } from "@/lib/dashboard";
import { VERSION } from "@/lib/release";
import { GITHUB_ORG_URL, GITHUB_REPO_URL } from "@/lib/structured-data";

const HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "public, max-age=300",
  "Access-Control-Allow-Origin": "*",
};

export function GET() {
  const apiOrigin = backendOrigin();
  const payload = {
    name: "Wormhole API",
    version: VERSION,
    apiOrigin,
    openapi: OPENAPI_URL,
    apiCatalog: `${SITE_ORIGIN}/.well-known/api-catalog`,
    docs: `${SITE_ORIGIN}/docs/api`,
    cli: `${SITE_ORIGIN}/cli`,
    sdk: `${SITE_ORIGIN}/sdk`,
    llmsTxt: `${SITE_ORIGIN}/llms.txt`,
    agentInstructions: `${SITE_ORIGIN}/agent-instructions.md`,
    githubOrg: GITHUB_ORG_URL,
    githubRepo: GITHUB_REPO_URL,
    endpoints: {
      siteStatus: `${SITE_ORIGIN}/api/status`,
      apiStatus: `${apiOrigin}/status`,
      createUser: `${apiOrigin}/v1/users`,
      createSession: `${apiOrigin}/v1/sessions`,
      proxy: `${apiOrigin}/p/{token}/{targetUrl}`,
    },
  };
  return new Response(`${JSON.stringify(payload, null, 2)}\n`, {
    status: 200,
    headers: HEADERS,
  });
}

export function HEAD() {
  return new Response(null, { status: 200, headers: HEADERS });
}

export function POST() {
  return methodNotAllowedResponse("POST", "/api", ["GET", "HEAD"]);
}

export function PUT() {
  return methodNotAllowedResponse("PUT", "/api", ["GET", "HEAD"]);
}

export function PATCH() {
  return methodNotAllowedResponse("PATCH", "/api", ["GET", "HEAD"]);
}

export function DELETE() {
  return methodNotAllowedResponse("DELETE", "/api", ["GET", "HEAD"]);
}
