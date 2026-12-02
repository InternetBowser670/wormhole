import { backendOrigin } from "@/lib/dashboard";
import { VERSION } from "@/lib/release";

export type ApiHealth = "online" | "degraded" | "offline" | "unconfigured";

export type ApiVersionMatch = "match" | "mismatch" | "unknown";

export type ApiStatusSnapshot = {
  status: ApiHealth;
  origin: string;
  endpoint: string;
  apiVersion: string | null;
  siteVersion: string;
  versionMatch: ApiVersionMatch;
  httpStatus: number | null;
  latencyMs: number | null;
  checkedAt: string;
  detail: string;
  source: "status" | "fallback" | "none";
};

const PROBE_TIMEOUT_MS = 5000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function describeFetchError(error: unknown): string {
  if (error instanceof Error) {
    if (error.name === "TimeoutError" || error.name === "AbortError") {
      return `The API did not respond within ${PROBE_TIMEOUT_MS / 1000} seconds.`;
    }
    return `Could not reach the API server (${error.message}).`;
  }
  return "Could not reach the API server.";
}

export async function checkApiStatus(originInput?: string): Promise<ApiStatusSnapshot> {
  const origin = (originInput ?? backendOrigin()).replace(/\/$/, "");
  const checkedAt = new Date().toISOString();

  if (!origin) {
    return {
      status: "unconfigured",
      origin: "",
      endpoint: "",
      apiVersion: null,
      siteVersion: VERSION,
      versionMatch: "unknown",
      httpStatus: null,
      latencyMs: null,
      checkedAt,
      detail: "No backend origin is configured for this site.",
      source: "none",
    };
  }

  const statusEndpoint = `${origin}/status`;
  const startedAt = Date.now();

  try {
    const response = await fetch(statusEndpoint, {
      method: "GET",
      cache: "no-store",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    const latencyMs = Math.max(0, Date.now() - startedAt);

    if (response.ok) {
      let payload: unknown = null;
      try {
        payload = await response.json();
      } catch {
        return {
          status: "degraded",
          origin,
          endpoint: statusEndpoint,
          apiVersion: null,
          siteVersion: VERSION,
          versionMatch: "unknown",
          httpStatus: response.status,
          latencyMs,
          checkedAt: new Date().toISOString(),
          detail: "The /status endpoint returned HTTP 200, but its JSON payload could not be parsed.",
          source: "status",
        };
      }

      if (
        isRecord(payload) &&
        payload.ok === true &&
        typeof payload.version === "string" &&
        payload.version.trim().length > 0
      ) {
        const apiVersion = payload.version.trim();
        const versionMatch: ApiVersionMatch = apiVersion === VERSION ? "match" : "mismatch";
        return {
          status: "online",
          origin,
          endpoint: statusEndpoint,
          apiVersion,
          siteVersion: VERSION,
          versionMatch,
          httpStatus: response.status,
          latencyMs,
          checkedAt: new Date().toISOString(),
          detail:
            versionMatch === "match"
              ? `The API is online and matches the current site version (${VERSION}).`
              : `The API is online on ${apiVersion}; the website is on ${VERSION}.`,
          source: "status",
        };
      }

      return {
        status: "degraded",
        origin,
        endpoint: statusEndpoint,
        apiVersion: null,
        siteVersion: VERSION,
        versionMatch: "unknown",
        httpStatus: response.status,
        latencyMs,
        checkedAt: new Date().toISOString(),
        detail: "The /status endpoint responded, but did not report ok: true with a version string.",
        source: "status",
      };
    }

    if (response.status === 404) {
      const fallbackEndpoint = `${origin}/backend.js`;
      const fallbackStart = Date.now();
      try {
        const fallback = await fetch(fallbackEndpoint, {
          method: "GET",
          cache: "no-store",
          signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        });
        const fallbackLatency = Math.max(0, Date.now() - fallbackStart);
        if (fallback.ok) {
          return {
            status: "online",
            origin,
            endpoint: fallbackEndpoint,
            apiVersion: null,
            siteVersion: VERSION,
            versionMatch: "unknown",
            httpStatus: fallback.status,
            latencyMs: fallbackLatency,
            checkedAt: new Date().toISOString(),
            detail:
              "The API is online (verified via /backend.js), but this deployed build does not serve /status yet to report its version.",
            source: "fallback",
          };
        }
        return {
          status: fallback.status >= 500 ? "offline" : "degraded",
          origin,
          endpoint: statusEndpoint,
          apiVersion: null,
          siteVersion: VERSION,
          versionMatch: "unknown",
          httpStatus: fallback.status,
          latencyMs: fallbackLatency,
          checkedAt: new Date().toISOString(),
          detail: `Both /status (HTTP 404) and /backend.js (HTTP ${fallback.status}) failed to confirm service health.`,
          source: "fallback",
        };
      } catch (fallbackError) {
        return {
          status: "offline",
          origin,
          endpoint: fallbackEndpoint,
          apiVersion: null,
          siteVersion: VERSION,
          versionMatch: "unknown",
          httpStatus: null,
          latencyMs: null,
          checkedAt: new Date().toISOString(),
          detail: describeFetchError(fallbackError),
          source: "fallback",
        };
      }
    }

    const health: ApiHealth =
      response.status === 502 || response.status === 503 || response.status === 504
        ? "offline"
        : "degraded";
    return {
      status: health,
      origin,
      endpoint: statusEndpoint,
      apiVersion: null,
      siteVersion: VERSION,
      versionMatch: "unknown",
      httpStatus: response.status,
      latencyMs,
      checkedAt: new Date().toISOString(),
      detail: `The API returned HTTP ${response.status} from /status.`,
      source: "status",
    };
  } catch (error) {
    return {
      status: "offline",
      origin,
      endpoint: statusEndpoint,
      apiVersion: null,
      siteVersion: VERSION,
      versionMatch: "unknown",
      httpStatus: null,
      latencyMs: null,
      checkedAt: new Date().toISOString(),
      detail: describeFetchError(error),
      source: "status",
    };
  }
}
