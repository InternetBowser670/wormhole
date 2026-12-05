import { connection } from "next/server";
import { methodNotAllowedResponse } from "@/lib/api-error";
import { checkApiStatus } from "@/lib/status";

const STATUS_HINT =
  "Use GET /api/status to retrieve live Wormhole API reachability and version information.";

export async function GET() {
  await connection();
  const snapshot = await checkApiStatus();
  return Response.json(snapshot, {
    headers: {
      "Cache-Control": "no-store",
    },
  });
}

export async function HEAD() {
  await connection();
  return new Response(null, {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export function POST() {
  return methodNotAllowedResponse("POST", "/api/status", ["GET", "HEAD"], STATUS_HINT);
}

export function PUT() {
  return methodNotAllowedResponse("PUT", "/api/status", ["GET", "HEAD"], STATUS_HINT);
}

export function PATCH() {
  return methodNotAllowedResponse("PATCH", "/api/status", ["GET", "HEAD"], STATUS_HINT);
}

export function DELETE() {
  return methodNotAllowedResponse("DELETE", "/api/status", ["GET", "HEAD"], STATUS_HINT);
}
