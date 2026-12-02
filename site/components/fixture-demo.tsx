"use client";

import { useState } from "react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectItemIndicator,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from "@ui-sdk/react/select";
import { CheckIcon, ChevronIcon, RefreshIcon } from "@/components/icons";
import { DEFAULT_BACKEND_ORIGIN } from "@/lib/dashboard";
import { FIXTURE_TARGET, proxyCall } from "@/lib/proxy-url";

const BACKEND_ORIGIN = (
  process.env.NEXT_PUBLIC_BACKEND_ORIGIN || DEFAULT_BACKEND_ORIGIN
).trim();
const TOKEN = "demo";

const targets = [
  { value: FIXTURE_TARGET, label: FIXTURE_TARGET, disabled: false },
  { value: "other", label: "Any other URL", disabled: true },
];

const comingSoon = (
  <article className="soon">
    <header>
      <p className="soon-mark">Coming soon</p>
      <h3>The fixture is not open yet</h3>
    </header>
    <p>
      This site does not call a server yet. Open fixture stays on this page
      until the proxy is public. It will only open the local fixture.
    </p>
  </article>
);

export function FixtureDemo() {
  const origin = BACKEND_ORIGIN.replace(/\/$/, "");
  const [target, setTarget] = useState(FIXTURE_TARGET);
  const [message, setMessage] = useState("");
  const [frameUrl, setFrameUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);

  function onOpen() {
    const call = proxyCall(origin, TOKEN, target);
    if (!call.ok) {
      setMessage(
        call.reason === "not-deployed"
          ? "Coming soon. This page does not call a server yet."
          : "The fixture is the only target.",
      );
      return;
    }
    setMessage("");
    setLoading(true);
    setFrameUrl(call.url);
    setReloadKey((count) => count + 1);
  }

  function onReload() {
    if (!frameUrl) return;
    setLoading(true);
    setReloadKey((count) => count + 1);
  }

  function onReset() {
    setFrameUrl(null);
    setLoading(false);
    setMessage("");
  }

  const barPath = frameUrl
    ? `/p/${TOKEN}/${FIXTURE_TARGET}`
    : FIXTURE_TARGET;
  const barTone = !origin
    ? "offline"
    : loading
      ? "loading"
      : frameUrl
        ? "live"
        : "ready";
  const barLabel = !origin
    ? "Offline"
    : loading
      ? "Loading"
      : frameUrl
        ? "Live"
        : "Ready";

  return (
    <section className="section demo-section" id="demo" aria-labelledby="demo-title">
      <div className="demo-header">
        <div className="demo-copy">
          <p className="eyebrow">Fixture preview</p>
          <h2 id="demo-title">Demo</h2>
          <p className="lede" id="origin-note">
            {origin
              ? "Loads the built-in fixture through the live Wormhole proxy with rewritten links and styles."
              : "The fixture is not open yet. Open fixture stays on this page."}
          </p>
          <div className="demo-meta">
            {origin ? (
              <span className="demo-pill">
                <span className="demo-pill-label">Backend</span>
                <code>{origin}</code>
              </span>
            ) : null}
            <span className="demo-pill">
              <span className="demo-pill-label">Allowlist</span>
              <code>{FIXTURE_TARGET}</code>
            </span>
          </div>
        </div>
        <div className="demo-controls">
          <div className="select-field">
            <Select
              items={targets}
              value={target}
              onValueChange={(next) => {
                if (typeof next === "string") {
                  setTarget(next);
                }
              }}
            >
              <SelectLabel>Target</SelectLabel>
              <SelectTrigger>
                <SelectValue />
                <ChevronIcon />
              </SelectTrigger>
              <SelectContent>
                {targets.map((item) => (
                  <SelectItem
                    key={item.value}
                    value={item.value}
                    label={item.label}
                    disabled={item.disabled}
                  >
                    <span>{item.label}</span>
                    {item.disabled ? <span className="hint">Not in this demo</span> : null}
                    <SelectItemIndicator>
                      <CheckIcon />
                    </SelectItemIndicator>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <button
            id="open-fixture"
            className="button primary"
            type="button"
            aria-describedby="origin-note"
            onClick={onOpen}
          >
            {frameUrl ? "Reopen fixture" : "Open fixture"}
          </button>
        </div>
      </div>

      <output className="result" id="result" htmlFor="open-fixture">
        {message}
      </output>

      <div className="demo-frame-mat">
        <div className="demo-bezel">
          <div className="demo-bezel-bar">
            <span className="bezel-dots" aria-hidden="true">
              <span className="dot dot-accent" />
              <span className="dot dot-warm" />
              <span className="dot dot-stone" />
            </span>
            <span className="demo-bezel-url" title={frameUrl || FIXTURE_TARGET}>
              {barPath}
            </span>
            <span className="demo-bezel-status" data-tone={barTone}>
              <span className="demo-bezel-dot" aria-hidden="true" />
              <span>{barLabel}</span>
            </span>
            {frameUrl ? (
              <div className="demo-bezel-actions">
                <button
                  type="button"
                  className="demo-bar-btn"
                  onClick={onReload}
                  aria-label="Reload fixture"
                  title="Reload fixture"
                >
                  <RefreshIcon spinning={loading} />
                  <span>Reload</span>
                </button>
                <button
                  type="button"
                  className="demo-bar-btn"
                  onClick={onReset}
                >
                  Clear
                </button>
              </div>
            ) : null}
          </div>

          <div className="viewport">
            {frameUrl ? (
              <iframe
                key={reloadKey}
                title="Browse"
                src={frameUrl}
                onLoad={() => setLoading(false)}
              />
            ) : origin ? (
              <div className="viewport-ready">
                <p className="soon-mark">Demo fixture</p>
                <h3>Ready to request the built-in fixture</h3>
                <p>
                  This demo is not an open proxy. Opening the fixture fetches{" "}
                  <code>{FIXTURE_TARGET}</code>, rewrites its stylesheet and
                  follow-up link on the server, and renders the response inside
                  this frame.
                </p>
                <button
                  type="button"
                  className="button primary"
                  onClick={onOpen}
                >
                  Open fixture
                </button>
              </div>
            ) : (
              comingSoon
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
