"use client";

import Link from "next/link";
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

export function FixtureDemo({
  embeddedOnDemoPage = false,
}: {
  embeddedOnDemoPage?: boolean;
} = {}) {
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
        call.reason === "missing-origin"
          ? "Backend origin is not configured."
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
  const barTone = loading
    ? "loading"
    : frameUrl
      ? "live"
      : "ready";
  const barLabel = loading
    ? "Loading"
    : frameUrl
      ? "Live"
      : "Ready";

  return (
    <section
      className="section demo-section home-reveal"
      id={embeddedOnDemoPage ? "fixture-demo" : "demo"}
      aria-labelledby={embeddedOnDemoPage ? "fixture-demo-title" : "demo-title"}
    >
      <div className="demo-header">
        <div className="demo-copy">
          <p className="eyebrow">
            {embeddedOnDemoPage
              ? "No sign-in required · Original demo"
              : "Fixture preview"}
          </p>
          <h2 id={embeddedOnDemoPage ? "fixture-demo-title" : "demo-title"}>
            {embeddedOnDemoPage ? "Built-in fixture demo" : "Demo"}
          </h2>
          <p className="lede" id="origin-note">
            Loads the built-in fixture through the live proxy. Links and styles
            come back rewritten.
          </p>
          <div className="demo-meta">
            <span className="demo-pill">
              <span className="demo-pill-label">Backend</span>
              <code>{origin}</code>
            </span>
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

      {embeddedOnDemoPage ? null : (
        <aside className="fixture-upgrade" aria-labelledby="fixture-upgrade-title">
          <p className="eyebrow">Free account · no credit card</p>
          <h3 id="fixture-upgrade-title">This fixture is not the full demo.</h3>
          <p>
            The frame below only loads one built-in page. Create an account and
            you get a much more detailed demo, free: DuckDuckGo and Google
            search, multiple tabs, and a real address bar. No credit card.
          </p>
          <Link className="button primary" href="/demo">
            Create a free account
          </Link>
        </aside>
      )}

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
            ) : (
              <div className="viewport-ready">
                <p className="demo-mark">Demo fixture</p>
                <h3>Ready to request the built-in fixture</h3>
                <p>This demo is not an open proxy.</p>
                <p>
                  Opening the fixture fetches <code>{FIXTURE_TARGET}</code>.
                  The server rewrites its stylesheet and follow-up link, then
                  draws the response in this frame.
                </p>
                <button
                  type="button"
                  className="button primary"
                  onClick={onOpen}
                >
                  Open fixture
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

    </section>
  );
}
