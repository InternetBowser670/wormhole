import { apiErrorResponse, OPENAPI_URL } from "@/lib/api-error";
import { backendOrigin } from "@/lib/dashboard";

async function respond(
  context: { params: Promise<{ slug: string[] }> },
  headOnly = false,
) {
  const { slug } = await context.params;
  const pathname = `/v1/${slug.join("/")}`;
  const apiOrigin = backendOrigin();

  if (pathname === "/v1/feedback" || pathname === "/v1/feedback/mcp") {
    const docs = "https://wormhole.internetbowser.com/docs/feedback";
    return apiErrorResponse(
      {
        error: "not_found",
        code: "WRONG_API_HOST",
        message: "Feedback API and MCP requests are served on the Wormhole API origin.",
        hint: `Use ${apiOrigin}${pathname} without an embedder API secret. See ${docs}.`,
        status: 404,
        docs,
      },
      undefined,
      headOnly,
    );
  }

  if (pathname === "/v1/topup") {
    return apiErrorResponse(
      {
        error: "not_found",
        code: "WRONG_API_HOST",
        message: "POST /v1/topup is served on the Wormhole API origin, not on the main website host.",
        hint: `Send POST ${apiOrigin}/v1/topup with Authorization: Bearer <whk_...> (or signed-in dashboard credentials + X-CSRF-Token) to run the x402 v2 top-up handshake. See ${OPENAPI_URL}.`,
        status: 404,
        docs: OPENAPI_URL,
      },
      undefined,
      headOnly,
    );
  }

  return apiErrorResponse(
    {
      error: "not_found",
      code: "WRONG_API_HOST",
      message: `Endpoint ${pathname} is not served on the main website host.`,
      hint: `Send Wormhole v1 API requests (POST /v1/users, POST /v1/sessions) to ${apiOrigin}${pathname} with Authorization: Bearer <whk_...>. Inspect ${OPENAPI_URL} for full schemas.`,
      status: 404,
      docs: OPENAPI_URL,
    },
    undefined,
    headOnly,
  );
}

export function GET(_request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(context);
}

export function HEAD(_request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(context, true);
}

export function POST(_request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(context);
}

export function PUT(_request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(context);
}

export function PATCH(_request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(context);
}

export function DELETE(_request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(context);
}
