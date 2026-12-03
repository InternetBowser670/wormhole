import { backendOrigin } from "@/lib/dashboard";
import { VERSION } from "@/lib/release";

export type ApiHealth = "online" | "draining" | "degraded" | "offline" | "unconfigured";

export type ApiVersionMatch = "match" | "mismatch" | "unknown";

export type BackendNodeStatus = {
  id: string;
  name: string;
  region?: string;
  host: string;
  status: ApiHealth;
  apiVersion: string | null;
  httpStatus: number | null;
  latencyMs: number | null;
  detail: string;
  checkedAt: string;
};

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
  nodes: BackendNodeStatus[];
};

type ConfiguredBackend = {
  id: string;
  name: string;
  region?: string;
  url: string;
};

const PROBE_TIMEOUT_MS = 5000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function describeFetchError(error: unknown): string {
  if (error instanceof Error) {
    if (error.name === "TimeoutError" || error.name === "AbortError") {
      return `Did not respond within ${PROBE_TIMEOUT_MS / 1000} seconds.`;
    }
    return `Unreachable (${error.message}).`;
  }
  return "Unreachable.";
}

function safeHostLabel(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

function parseConfiguredBackends(primaryOrigin: string): ConfiguredBackend[] {
  const raw = (
    process.env.WORMHOLE_BACKENDS ||
    process.env.NEXT_PUBLIC_WORMHOLE_BACKENDS ||
    ""
  ).trim();

  if (!raw) {
    if (!primaryOrigin) return [];
    return [
      {
        id: "primary",
        name: "Primary API",
        url: primaryOrigin,
      },
    ];
  }

  if (raw.startsWith("[")) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        const out: ConfiguredBackend[] = [];
        for (let i = 0; i < parsed.length; i++) {
          const item = parsed[i];
          if (!isRecord(item) || typeof item.url !== "string" || !item.url.trim()) continue;
          const url = item.url.trim().replace(/\/$/, "");
          out.push({
            id:
              typeof item.id === "string" && item.id.trim()
                ? item.id.trim()
                : `vm-${i + 1}`,
            name:
              typeof item.name === "string" && item.name.trim()
                ? item.name.trim()
                : `VM ${i + 1}`,
            region:
              typeof item.region === "string" && item.region.trim()
                ? item.region.trim()
                : undefined,
            url,
          });
        }
        if (out.length > 0) return out;
      }
    } catch {
      // Fall through to comma-separated parser
    }
  }

  const out: ConfiguredBackend[] = [];
  const parts = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  for (let i = 0; i < parts.length; i++) {
    const entry = parts[i];
    const eq = entry.indexOf("=");
    if (eq > 0 && !entry.slice(0, eq).includes("://")) {
      const name = entry.slice(0, eq).trim();
      const url = entry.slice(eq + 1).trim().replace(/\/$/, "");
      if (url) {
        out.push({
          id: `vm-${i + 1}`,
          name: name || `VM ${i + 1}`,
          url,
        });
      }
    } else {
      const url = entry.replace(/\/$/, "");
      out.push({
        id: `vm-${i + 1}`,
        name: safeHostLabel(url),
        url,
      });
    }
  }
  return out;
}

async function probeSingleBackend(
  backend: ConfiguredBackend
): Promise<BackendNodeStatus> {
  const statusEndpoint = `${backend.url}/status`;
  const startedAt = Date.now();
  try {
    const response = await fetch(statusEndpoint, {
      method: "GET",
      cache: "no-store",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    const latencyMs = Math.max(0, Date.now() - startedAt);
    let payload: unknown = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }

    if (response.ok) {
      if (
        isRecord(payload) &&
        payload.ok === true &&
        typeof payload.version === "string" &&
        payload.version.trim().length > 0
      ) {
        return {
          id: backend.id,
          name: backend.name,
          region: backend.region,
          host: safeHostLabel(backend.url),
          status: "online",
          apiVersion: payload.version.trim(),
          httpStatus: response.status,
          latencyMs,
          detail: "Healthy (/status 200)",
          checkedAt: new Date().toISOString(),
        };
      }
      return {
        id: backend.id,
        name: backend.name,
        region: backend.region,
        host: safeHostLabel(backend.url),
        status: "degraded",
        apiVersion: null,
        httpStatus: response.status,
        latencyMs,
        detail: "Unexpected /status JSON payload",
        checkedAt: new Date().toISOString(),
      };
    }

    if (
      response.status === 503 &&
      isRecord(payload) &&
      payload.status === "draining"
    ) {
      return {
        id: backend.id,
        name: backend.name,
        region: backend.region,
        host: safeHostLabel(backend.url),
        status: "draining",
        apiVersion:
          typeof payload.version === "string" ? payload.version.trim() : null,
        httpStatus: response.status,
        latencyMs,
        detail: "Draining in-flight requests (HTTP 503)",
        checkedAt: new Date().toISOString(),
      };
    }

    if (response.status === 404) {
      const fb = await fetch(`${backend.url}/backend.js`, {
        method: "GET",
        cache: "no-store",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (fb.ok) {
        return {
          id: backend.id,
          name: backend.name,
          region: backend.region,
          host: safeHostLabel(backend.url),
          status: "online",
          apiVersion: null,
          httpStatus: fb.status,
          latencyMs: Math.max(0, Date.now() - startedAt),
          detail: "Online via /backend.js fallback",
          checkedAt: new Date().toISOString(),
        };
      }
    }

    return {
      id: backend.id,
      name: backend.name,
      region: backend.region,
      host: safeHostLabel(backend.url),
      status:
        response.status === 502 ||
        response.status === 503 ||
        response.status === 504
          ? "offline"
          : "degraded",
      apiVersion: null,
      httpStatus: response.status,
      latencyMs,
      detail: `Returned HTTP ${response.status}`,
      checkedAt: new Date().toISOString(),
    };
  } catch (error) {
    return {
      id: backend.id,
      name: backend.name,
      region: backend.region,
      host: safeHostLabel(backend.url),
      status: "offline",
      apiVersion: null,
      httpStatus: null,
      latencyMs: null,
      detail: describeFetchError(error),
      checkedAt: new Date().toISOString(),
    };
  }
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
      nodes: [],
    };
  }

  const configuredNodes = parseConfiguredBackends(origin);
  const statusEndpoint = `${origin}/status`;
  const startedAt = Date.now();

  const nodesPromise = Promise.all(configuredNodes.map(probeSingleBackend));

  try {
    const response = await fetch(statusEndpoint, {
      method: "GET",
      cache: "no-store",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    const latencyMs = Math.max(0, Date.now() - startedAt);
    const nodes = await nodesPromise;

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
          nodes,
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
          nodes,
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
        nodes,
      };
    }

    if (response.status === 503) {
      try {
        const payload = await response.json();
        if (isRecord(payload) && payload.status === "draining") {
          return {
            status: "draining",
            origin,
            endpoint: statusEndpoint,
            apiVersion:
              typeof payload.version === "string" ? payload.version.trim() : null,
            siteVersion: VERSION,
            versionMatch: "unknown",
            httpStatus: response.status,
            latencyMs,
            checkedAt: new Date().toISOString(),
            detail: "The API is draining in-flight requests before shutdown (HTTP 503).",
            source: "status",
            nodes,
          };
        }
      } catch {
        // fall through to standard 503 handling
      }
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
            nodes,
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
          nodes,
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
          nodes,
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
      nodes,
    };
  } catch (error) {
    const nodes = await nodesPromise;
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
      nodes,
    };
  }
}
