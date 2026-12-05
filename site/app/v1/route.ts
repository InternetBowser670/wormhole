import { apiErrorResponse, OPENAPI_URL } from "@/lib/api-error";
import { backendOrigin } from "@/lib/dashboard";

function respond(headOnly = false) {
  const apiOrigin = backendOrigin();
  return apiErrorResponse(
    {
      error: "not_found",
      code: "WRONG_API_HOST",
      message: "The Wormhole v1 API is hosted on the API origin, not on the main website domain.",
      hint: `Send POST /v1/users and POST /v1/sessions requests to ${apiOrigin} with Authorization: Bearer <whk_...>. See ${OPENAPI_URL} for the OpenAPI specification.`,
      status: 404,
      docs: OPENAPI_URL,
    },
    undefined,
    headOnly,
  );
}

export function GET() {
  return respond();
}

export function HEAD() {
  return respond(true);
}

export function POST() {
  return respond();
}

export function PUT() {
  return respond();
}

export function PATCH() {
  return respond();
}

export function DELETE() {
  return respond();
}
