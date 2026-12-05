import { methodNotAllowedResponse } from "@/lib/api-error";
import { buildOpenApiSpec } from "@/lib/openapi";

const HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "public, max-age=300",
  "Access-Control-Allow-Origin": "*",
};

export function GET() {
  return new Response(`${JSON.stringify(buildOpenApiSpec(), null, 2)}\n`, {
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
  return methodNotAllowedResponse("POST", "/openapi.json", ["GET", "HEAD"]);
}

export function PUT() {
  return methodNotAllowedResponse("PUT", "/openapi.json", ["GET", "HEAD"]);
}

export function PATCH() {
  return methodNotAllowedResponse("PATCH", "/openapi.json", ["GET", "HEAD"]);
}

export function DELETE() {
  return methodNotAllowedResponse("DELETE", "/openapi.json", ["GET", "HEAD"]);
}
