export type ApiErrorPayload = {
  error: string;
  code: string;
  message: string;
  hint: string;
  status: number;
  docs: string;
};

export const SITE_ORIGIN = "https://wormhole.internetbowser.com";
export const API_DOCS_URL = `${SITE_ORIGIN}/docs/api`;
export const OPENAPI_URL = `${SITE_ORIGIN}/openapi.json`;

export function createApiErrorPayload(input: {
  error: string;
  code: string;
  message: string;
  hint: string;
  status: number;
  docs?: string;
}): ApiErrorPayload {
  return {
    error: input.error,
    code: input.code,
    message: input.message,
    hint: input.hint,
    status: input.status,
    docs: input.docs ?? API_DOCS_URL,
  };
}

export function apiErrorResponse(
  input: {
    error: string;
    code: string;
    message: string;
    hint: string;
    status: number;
    docs?: string;
  },
  extraHeaders?: Record<string, string>,
  headOnly = false,
): Response {
  const payload = createApiErrorPayload(input);
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  return new Response(headOnly ? null : `${JSON.stringify(payload, null, 2)}\n`, {
    status: payload.status,
    headers,
  });
}

export function methodNotAllowedResponse(
  method: string,
  path: string,
  allowed: readonly string[],
  hint?: string,
  headOnly = false,
): Response {
  const allowHeader = allowed.join(", ");
  return apiErrorResponse(
    {
      error: "method_not_allowed",
      code: "METHOD_NOT_ALLOWED",
      message: `HTTP ${method} is not supported on ${path}.`,
      hint:
        hint ??
        `Retry using one of the allowed methods (${allowHeader}), or inspect ${OPENAPI_URL} for supported endpoints.`,
      status: 405,
      docs: OPENAPI_URL,
    },
    { Allow: allowHeader },
    headOnly,
  );
}

export function notFoundApiResponse(
  path: string,
  hint?: string,
  extraHeaders?: Record<string, string>,
  headOnly = false,
): Response {
  return apiErrorResponse(
    {
      error: "not_found",
      code: "API_ENDPOINT_NOT_FOUND",
      message: `No API endpoint exists at ${path}.`,
      hint:
        hint ??
        `Available website API endpoints: GET /api and GET /api/status. Hosted proxy API endpoints (POST /v1/users, POST /v1/sessions, GET /status) run on https://wormhole-api.internetbowser.com. Inspect ${OPENAPI_URL} for the complete specification.`,
      status: 404,
      docs: OPENAPI_URL,
    },
    extraHeaders,
    headOnly,
  );
}
