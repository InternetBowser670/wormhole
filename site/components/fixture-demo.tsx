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
import { CheckIcon, ChevronIcon } from "@/components/icons";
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
    setFrameUrl(call.url);
  }

  return (
    <section className="section demo-section" id="demo" aria-labelledby="demo-title">
      <div className="demo-header">
        <div>
          <p className="eyebrow">Fixture preview</p>
          <h2 id="demo-title">Demo</h2>
          <p className="lede" id="origin-note">
            {origin
              ? `Backend origin is ${origin}. Open fixture requests only ${FIXTURE_TARGET}.`
              : "The fixture is not open yet. Open fixture stays on this page."}
          </p>
          <p className="aside">
            The demo is not an open proxy. It only opens <code>{FIXTURE_TARGET}</code>.
          </p>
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
            Open fixture
          </button>
        </div>
      </div>

      <output className="result" id="result" htmlFor="open-fixture">
        {message}
      </output>

      <div className="viewport">
        {frameUrl ? (
          <iframe title="Browse" src={frameUrl} />
        ) : origin ? (
          <p className="viewport-idle">Nothing has been requested.</p>
        ) : (
          comingSoon
        )}
      </div>
    </section>
  );
}
