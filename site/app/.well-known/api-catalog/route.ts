import { methodNotAllowedResponse } from "@/lib/api-error";
import { buildApiCatalog } from "@/lib/openapi";

const HEADERS = {
  "Content-Type": 'application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727"',
  "Cache-Control": "public, max-age=300",
  "Access-Control-Allow-Origin": "*",
};

export function GET() {
  return new Response(`${JSON.stringify(buildApiCatalog(), null, 2)}\n`, {
    status: 200,
    headers: HEADERS,
  });
}

export function HEAD() {
  return new Response(null, {
    status: 200,
    headers: HEADERS,
  });
}

export function POST() {
  return methodNotAllowedResponse("POST", "/.well-known/api-catalog", ["GET", "HEAD"]);
}

export function PUT() {
  return methodNotAllowedResponse("PUT", "/.well-known/api-catalog", ["GET", "HEAD"]);
}

export function PATCH() {
  return methodNotAllowedResponse("PATCH", "/.well-known/api-catalog", ["GET", "HEAD"]);
}

export function DELETE() {
  return methodNotAllowedResponse("DELETE", "/.well-known/api-catalog", ["GET", "HEAD"]);
}
