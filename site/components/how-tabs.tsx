"use client";

import { useEffect, useRef, useState } from "react";

const steps = [
  {
    title: "Embed",
    lead: "Your backend mints a short-lived session.",
    body: "<WormholeFrame> renders an isolated iframe on Wormhole’s origin, or on your verified domain. The browser never holds an API secret.",
  },
  {
    title: "Tunnel",
    lead: "The visitor’s browser speaks TLS itself.",
    body: "Traffic goes through /t/<token>/… and Wormhole’s SSRF-guarded relay. Wormhole carries ciphertext, and counts the bytes.",
  },
  {
    title: "Rewrite",
    lead: "The page is rebuilt inside the frame.",
    body: "A Service Worker rewrites HTML, CSS, URLs, and JavaScript. If that worker is unavailable, the server-side v1 route (/p/*) is the fallback.",
  },
] as const;

function Dots() {
  return (
    <span className="bezel-dots">
      <span className="dot dot-accent" />
      <span className="dot dot-warm" />
      <span className="dot dot-stone" />
    </span>
  );
}

function KeySlash() {
  return (
    <svg viewBox="0 0 72 72" width="72" height="72" aria-hidden="true">
      <circle cx="24" cy="28" r="12" fill="none" stroke="currentColor" strokeWidth="2.75" />
      <path
        d="M34 28h26M52 28v10M60 28v6"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.75"
        strokeLinecap="round"
      />
      <path d="M14 58 58 14" fill="none" stroke="var(--bad-ink)" strokeWidth="3.25" strokeLinecap="round" />
    </svg>
  );
}

function LockMark() {
  return (
    <svg viewBox="0 0 48 48" width="52" height="52" aria-hidden="true">
      <rect x="9" y="20" width="30" height="20" rx="4" fill="none" stroke="currentColor" strokeWidth="2.5" />
      <path d="M16 20v-6a8 8 0 0 1 16 0v6" fill="none" stroke="currentColor" strokeWidth="2.5" />
      <circle cx="24" cy="30" r="2.4" fill="currentColor" />
    </svg>
  );
}

function EmbedArt() {
  return (
    <div className="session-art" aria-hidden="true">
      <div className="art-window">
        <div className="art-bar">
          <Dots />
          <span className="art-url">your product</span>
        </div>
        <div className="art-frame">
          <div className="art-bar art-bar-accent">
            <span className="art-url">WormholeFrame</span>
            <span className="art-tag">iframe</span>
          </div>
          <div className="art-page">
            <span className="art-skel art-skel-title" />
            <span className="art-skel" />
            <span className="art-skel art-skel-short" />
          </div>
        </div>
      </div>
      <div className="art-callout">
        <KeySlash />
        <p>No API secret</p>
      </div>
    </div>
  );
}

function TunnelArt() {
  return (
    <div className="session-art art-tunnel" aria-hidden="true">
      <div className="art-node">
        <span className="art-kicker">Browser</span>
        <LockMark />
        <span className="art-kicker">TLS ends here</span>
      </div>
      <div className="art-flow">
        <span className="art-bytes">9f a3</span>
        <span className="art-bytes">c1 70</span>
        <span className="art-bytes">2b e8</span>
        <div className="art-relay">
          <span>Relay</span>
          <strong>bytes</strong>
        </div>
        <span className="art-bytes">e4 12</span>
        <span className="art-bytes">88 b6</span>
        <span className="art-bytes">d0 5c</span>
      </div>
      <div className="art-node">
        <span className="art-kicker">Target</span>
        <div className="art-mini">
          <span className="art-url">:443</span>
        </div>
        <span className="art-kicker">ciphertext</span>
      </div>
    </div>
  );
}

function RewriteArt() {
  return (
    <div className="session-art art-rewrite" aria-hidden="true">
      <div className="art-sheets">
        <span>HTML</span>
        <span>CSS</span>
        <span>JS</span>
      </div>
      <div className="art-worker">
        <span className="art-kicker">Service Worker</span>
        <span className="art-arrow">rewrites</span>
      </div>
      <div className="art-window">
        <div className="art-bar">
          <Dots />
          <span className="art-url">rebuilt page</span>
        </div>
        <div className="art-page">
          <span className="art-skel art-skel-title" />
          <span className="art-skel" />
          <span className="art-skel art-skel-mid" />
        </div>
      </div>
      <p className="art-fallback">Worker unavailable: server route /p/*</p>
    </div>
  );
}

const art = [EmbedArt, TunnelArt, RewriteArt] as const;

function slideElements(track: HTMLElement) {
  return [...track.querySelectorAll<HTMLElement>("[data-slide]")];
}

function nearestIndex(track: HTMLElement) {
  const slides = slideElements(track);
  const center = track.scrollLeft + track.clientWidth / 2;
  let best = 0;
  let bestDist = Number.POSITIVE_INFINITY;
  slides.forEach((slide, index) => {
    const slideCenter = slide.offsetLeft + slide.offsetWidth / 2;
    const dist = Math.abs(slideCenter - center);
    if (dist < bestDist) {
      bestDist = dist;
      best = index;
    }
  });
  return best;
}

export function HowTabs() {
  const trackRef = useRef<HTMLDivElement>(null);
  const prevRef = useRef<HTMLButtonElement>(null);
  const nextRef = useRef<HTMLButtonElement>(null);
  const pending = useRef<number | null>(null);
  const requestedLeft = useRef<number | null>(null);
  const announced = useRef<number | null>(null);
  const [active, setActive] = useState(0);
  const [status, setStatus] = useState("");

  useEffect(() => {
    const track = trackRef.current;
    if (!track) return;

    let frame = 0;
    let timer = 0;

    const publish = (index: number) => {
      setActive(index);
      if (announced.current === null) {
        announced.current = index;
        return;
      }
      if (announced.current === index) return;
      announced.current = index;
      const step = steps[index];
      setStatus(`${step.title}. Step ${index + 1} of ${steps.length}.`);
    };

    const settle = () => {
      if (pending.current !== null && requestedLeft.current !== null) {
        if (Math.abs(track.scrollLeft - requestedLeft.current) > 12) return;
      }
      pending.current = null;
      requestedLeft.current = null;
      publish(nearestIndex(track));
    };

    const onScroll = () => {
      if (pending.current !== null) return;
      if (frame) return;
      frame = window.requestAnimationFrame(() => {
        frame = 0;
        setActive(nearestIndex(track));
      });
    };

    const onScrollEndFallback = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(settle, 120);
    };

    const release = () => {
      pending.current = null;
      requestedLeft.current = null;
    };

    const supportsScrollEnd = "onscrollend" in window;
    track.addEventListener("scroll", onScroll, { passive: true });
    track.addEventListener("pointerdown", release);
    track.addEventListener("wheel", release, { passive: true });
    track.addEventListener("keydown", release);
    if (supportsScrollEnd) track.addEventListener("scrollend", settle);
    else track.addEventListener("scroll", onScrollEndFallback, { passive: true });

    const observer = new ResizeObserver(() => {
      if (pending.current !== null) return;
      setActive(nearestIndex(track));
    });
    observer.observe(track);
    publish(nearestIndex(track));

    return () => {
      window.cancelAnimationFrame(frame);
      window.clearTimeout(timer);
      observer.disconnect();
      track.removeEventListener("scroll", onScroll);
      track.removeEventListener("pointerdown", release);
      track.removeEventListener("wheel", release);
      track.removeEventListener("keydown", release);
      if (supportsScrollEnd) track.removeEventListener("scrollend", settle);
      else track.removeEventListener("scroll", onScrollEndFallback);
    };
  }, []);

  useEffect(() => {
    if (active === 0 && document.activeElement === prevRef.current) {
      nextRef.current?.focus();
    }
    if (active === steps.length - 1 && document.activeElement === nextRef.current) {
      prevRef.current?.focus();
    }
  }, [active]);

  function go(index: number) {
    const track = trackRef.current;
    if (!track) return;
    const slides = slideElements(track);
    const slide = slides[index];
    if (!slide) return;
    const max = Math.max(0, track.scrollWidth - track.clientWidth);
    const left = Math.min(
      max,
      Math.max(0, slide.offsetLeft - (track.clientWidth - slide.offsetWidth) / 2),
    );
    setActive(index);
    if (Math.abs(track.scrollLeft - left) < 2) {
      pending.current = null;
      requestedLeft.current = null;
      return;
    }
    pending.current = index;
    requestedLeft.current = left;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    track.scrollTo({ left, behavior: reduce ? "auto" : "smooth" });
  }

  function stepBy(direction: number) {
    const track = trackRef.current;
    if (!track) return;
    const count = slideElements(track).length;
    const base = pending.current ?? nearestIndex(track);
    const index = Math.max(0, Math.min(count - 1, base + direction));
    go(index);
  }

  return (
    <section
      className="section session-carousel"
      aria-roledescription="carousel"
      aria-labelledby="how-title"
    >
      <div className="session-head">
        <div className="home-intro home-reveal">
          <p className="eyebrow">Session</p>
          <h2 id="how-title">How a session works</h2>
          <p>Embed. Then the tunnel. Then the rewrite.</p>
        </div>
        <div className="session-controls">
          <button
            ref={prevRef}
            type="button"
            className="button"
            onClick={() => stepBy(-1)}
            disabled={active === 0}
          >
            Previous
          </button>
          <button
            ref={nextRef}
            type="button"
            className="button"
            onClick={() => stepBy(1)}
            disabled={active === steps.length - 1}
          >
            Next
          </button>
        </div>
      </div>

      <div
        ref={trackRef}
        className="session-track"
        tabIndex={0}
        role="group"
        aria-label="Session steps"
      >
        {steps.map((step, index) => {
          const Graphic = art[index];
          return (
            <div
              key={step.title}
              className="session-slide"
              data-slide
              data-snapped={index === active ? "true" : "false"}
              role="group"
              aria-roledescription="slide"
              aria-label={`${index + 1} of ${steps.length}`}
            >
              <article className="how-step">
                <Graphic />
                <div className="session-copy">
                  <div className="session-title-row">
                    <span className="how-index" aria-hidden="true">
                      {index + 1}
                    </span>
                    <h3>{step.title}</h3>
                  </div>
                  <p className="how-lead">{step.lead}</p>
                  <p>{step.body}</p>
                </div>
              </article>
            </div>
          );
        })}
      </div>

      <p className="session-status" role="status" aria-live="polite">
        {status}
      </p>

      <nav className="session-markers" aria-label="Choose a step">
        {steps.map((step, index) => (
          <button
            key={step.title}
            type="button"
            aria-current={index === active ? "true" : undefined}
            aria-label={`Go to ${step.title}, step ${index + 1} of ${steps.length}`}
            onClick={() => go(index)}
          >
            <span className="session-marker-index" aria-hidden="true">
              {index + 1}
            </span>
            {step.title}
          </button>
        ))}
      </nav>
    </section>
  );
}
