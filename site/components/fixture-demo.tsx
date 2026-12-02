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
import { FIXTURE_TARGET, proxyCall } from "@/lib/proxy-url";

const BACKEND_ORIGIN = process.env.NEXT_PUBLIC_BACKEND_ORIGIN ?? "";
const TOKEN = "demo";

const targets = [
  { value: FIXTURE_TARGET, label: FIXTURE_TARGET, disabled: false },
  { value: "other", label: "Any other URL", disabled: true },
];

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
          ? "No server is configured. This button calls the backend after deploy."
          : "The fixture is the only target.",
      );
      return;
    }
    setMessage("");
    setFrameUrl(call.url);
  }

  return (
    <section className="section" id="demo" aria-labelledby="demo-title">
      <h2 id="demo-title">Demo</h2>
      <p className="lede" id="origin-note">
        {origin
          ? `Backend origin is ${origin}. Open fixture requests only ${FIXTURE_TARGET}.`
          : "NEXT_PUBLIC_BACKEND_ORIGIN is empty, so this site does not call a server. Open fixture does not navigate."}
      </p>
      <p>
        The demo is not an open proxy. It only opens {FIXTURE_TARGET} after a
        C++ server is deployed. Until then the button does not navigate.
      </p>
      <div className="demo-controls">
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
                {item.label}
                {item.disabled ? <span className="hint">Not in this demo</span> : null}
                <SelectItemIndicator>
                  <CheckIcon />
                </SelectItemIndicator>
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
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
      <output className="result" id="result" htmlFor="open-fixture">
        {message}
      </output>
      <div className="viewport">
        {frameUrl ? (
          <iframe title="Browse" src={frameUrl} />
        ) : (
          <p className="viewport-idle">Nothing has been requested.</p>
        )}
      </div>
    </section>
  );
}
