"use client";

import Link from "next/link";
import { useState } from "react";
import { RefreshIcon } from "@/components/icons";
import type { ApiHealth, ApiStatusSnapshot } from "@/lib/status";

function healthLabel(status: ApiHealth): string {
  switch (status) {
    case "online":
      return "Online";
    case "draining":
      return "Draining";
    case "degraded":
      return "Degraded";
    case "offline":
      return "Offline";
    case "unconfigured":
      return "Not configured";
  }
}

function healthTone(status: ApiHealth): "ok" | "warn" | "bad" | "muted" {
  switch (status) {
    case "online":
      return "ok";
    case "draining":
    case "degraded":
      return "warn";
    case "offline":
      return "bad";
    case "unconfigured":
      return "muted";
  }
}

function versionSummary(snapshot: ApiStatusSnapshot): {
  label: string;
  tone: "ok" | "warn" | "muted";
} {
  if (snapshot.versionMatch === "match") {
    return { label: "In sync with site", tone: "ok" };
  }
  if (snapshot.versionMatch === "mismatch") {
    return { label: `Site is ${snapshot.siteVersion}`, tone: "warn" };
  }
  if (snapshot.source === "fallback") {
    return { label: "Older server build", tone: "warn" };
  }
  return { label: "Unavailable", tone: "muted" };
}

function probeSourceLabel(source: ApiStatusSnapshot["source"]): string {
  switch (source) {
    case "status":
      return "GET /status (JSON)";
    case "fallback":
      return "GET /backend.js (fallback)";
    case "none":
      return "None";
  }
}

function formatUtcTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;
}

export function StatusPanel({ initial }: { initial: ApiStatusSnapshot }) {
  const [snapshot, setSnapshot] = useState<ApiStatusSnapshot>(initial);
  const [checking, setChecking] = useState(false);
  const [refreshError, setRefreshError] = useState("");

  async function onRefresh() {
    setChecking(true);
    setRefreshError("");
    try {
      const response = await fetch("/api/status", {
        method: "GET",
        cache: "no-store",
        headers: { Accept: "application/json" },
      });
      if (!response.ok) {
        setRefreshError(`Status check failed with HTTP ${response.status}.`);
        return;
      }
      const next = (await response.json()) as ApiStatusSnapshot;
      setSnapshot(next);
    } catch {
      setRefreshError("Could not reach the status endpoint to refresh.");
    } finally {
      setChecking(false);
    }
  }

  const tone = healthTone(snapshot.status);
  const versionBadge = versionSummary(snapshot);

  return (
    <div className="stack">
      <section
        className="surface-card status-hero-card"
        data-tone={tone}
        aria-labelledby="api-health-heading"
        aria-live="polite"
      >
        <div className="status-hero-top">
          <div className="status-hero-main">
            <span className="status-pill" data-tone={tone}>
              <span className="status-dot" aria-hidden="true" />
              <span>{healthLabel(snapshot.status)}</span>
            </span>
            <h2 id="api-health-heading" className="status-hero-title">
              {snapshot.status === "online"
                ? "Wormhole API is online"
                : snapshot.status === "draining"
                  ? "Wormhole API is draining"
                  : snapshot.status === "degraded"
                    ? "Wormhole API is degraded"
                    : snapshot.status === "offline"
                      ? "Wormhole API is offline"
                      : "Wormhole API is not configured"}
            </h2>
            <p className="aside">{snapshot.detail}</p>
          </div>
          <button
            type="button"
            className="button"
            onClick={onRefresh}
            disabled={checking}
          >
            <RefreshIcon spinning={checking} />
            <span>{checking ? "Checking…" : "Check again"}</span>
          </button>
        </div>

        <div className="status-metrics">
          <div className="status-metric">
            <span className="status-metric-label">API status</span>
            <strong className="status-metric-value" data-tone={tone}>
              {healthLabel(snapshot.status)}
            </strong>
          </div>
          <div className="status-metric">
            <span className="status-metric-label">API version</span>
            <strong className="status-metric-value nums">
              {snapshot.apiVersion ?? (snapshot.source === "fallback" ? "Not reported" : "—")}
            </strong>
          </div>
          <div className="status-metric">
            <span className="status-metric-label">Response time</span>
            <strong className="status-metric-value nums">
              {snapshot.latencyMs !== null ? `${snapshot.latencyMs} ms` : "—"}
            </strong>
          </div>
        </div>

        {refreshError ? (
          <p className="row-status" role="alert">
            {refreshError}
          </p>
        ) : null}
      </section>

      <div className="dash-grid">
        <section className="surface-card" aria-labelledby="endpoint-heading">
          <div className="card-head">
            <h2 id="endpoint-heading">Endpoint check</h2>
            <span className="status-chip" data-tone={tone}>
              {snapshot.httpStatus !== null ? `HTTP ${snapshot.httpStatus}` : "No response"}
            </span>
          </div>
          <dl className="dash-fields">
            <dt>Origin</dt>
            <dd>
              {snapshot.origin ? (
                <code>{snapshot.origin}</code>
              ) : (
                <span>Not set</span>
              )}
            </dd>
            <dt>Probed URL</dt>
            <dd>
              {snapshot.endpoint ? (
                <a href={snapshot.endpoint}>
                  <code>{snapshot.endpoint}</code>
                </a>
              ) : (
                <span>—</span>
              )}
            </dd>
            <dt>Method</dt>
            <dd>{probeSourceLabel(snapshot.source)}</dd>
            <dt>Last checked</dt>
            <dd className="nums">
              <time dateTime={snapshot.checkedAt}>
                {formatUtcTimestamp(snapshot.checkedAt)}
              </time>
            </dd>
          </dl>
        </section>

        <section className="surface-card" aria-labelledby="version-heading">
          <div className="card-head">
            <h2 id="version-heading">Version</h2>
            <span className="status-chip" data-tone={versionBadge.tone}>
              {versionBadge.label}
            </span>
          </div>
          <dl className="dash-fields">
            <dt>API server</dt>
            <dd className="nums">
              {snapshot.apiVersion ? (
                <code>{snapshot.apiVersion}</code>
              ) : snapshot.source === "fallback" ? (
                <span>Not reported by running build</span>
              ) : (
                <span>Unavailable</span>
              )}
            </dd>
            <dt>Website</dt>
            <dd className="nums">
              <Link href="/changelog">
                <code>{snapshot.siteVersion}</code>
              </Link>
            </dd>
            <dt>Status route</dt>
            <dd>
              <code>GET /status</code>
            </dd>
            <dt>Payload</dt>
            <dd>
              <code>
                {snapshot.apiVersion
                  ? `{"ok":true,"version":"${snapshot.apiVersion}"}`
                  : "Awaiting /status JSON response"}
              </code>
            </dd>
          </dl>
        </section>
      </div>

      {snapshot.nodes.length > 0 ? (
        <section className="surface-card" aria-labelledby="backend-vms-heading">
          <div className="card-head">
            <div>
              <h2 id="backend-vms-heading">Backend VMs</h2>
              <p className="aside">
                Individual server nodes behind the load balancer. Configure{" "}
                <code>WORMHOLE_BACKENDS</code> to track additional VMs.
              </p>
            </div>
            <span
              className="status-chip"
              data-tone={
                snapshot.nodes.every((n) => n.status === "online")
                  ? "ok"
                  : snapshot.nodes.some((n) => n.status === "online")
                    ? "warn"
                    : "bad"
              }
            >
              {snapshot.nodes.filter((n) => n.status === "online").length} /{" "}
              {snapshot.nodes.length} online
            </span>
          </div>

          <ul className="status-nodes-list">
            {snapshot.nodes.map((node) => {
              const nodeTone = healthTone(node.status);
              return (
                <li key={node.id} className="status-node-row" data-tone={nodeTone}>
                  <div className="status-node-main">
                    <span className="status-pill" data-tone={nodeTone}>
                      <span className="status-dot" aria-hidden="true" />
                      <span>{healthLabel(node.status)}</span>
                    </span>
                    <div className="status-node-ident">
                      <strong className="status-node-name">{node.name}</strong>
                      <span className="status-node-meta">
                        <code>{node.host}</code>
                        {node.region ? <span> · {node.region}</span> : null}
                      </span>
                    </div>
                  </div>
                  <div className="status-node-stats nums">
                    <span className="status-node-detail">{node.detail}</span>
                    {node.apiVersion ? (
                      <code className="status-chip">{node.apiVersion}</code>
                    ) : null}
                    <span className="status-node-latency">
                      {node.latencyMs !== null ? `${node.latencyMs} ms` : "—"}
                    </span>
                  </div>
                </li>
              );
            })}
          </ul>
        </section>
      ) : null}
    </div>
  );
}
