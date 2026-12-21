"use client";

import { animate, inView, scopeMotion, scroll, stagger } from "motion";
import { useEffect, useRef } from "react";
import styles from "./session-walkthrough.module.css";

const steps = [
  {
    title: "Embed",
    lead: "Your backend creates a short-lived session.",
    body: "WormholeFrame opens an isolated iframe on Wormhole’s origin or your verified domain. The API secret stays on your server.",
    art: <Embed />,
  },
  {
    title: "Tunnel",
    lead: "The visitor’s browser connects to the target over TLS.",
    body: "Wormhole checks the destination and relays encrypted bytes in both directions. Only the browser and the target can read the traffic.",
    art: <Tunnel />,
  },
  {
    title: "Rewrite",
    lead: "The browser rebuilds the page inside the frame.",
    body: "A Service Worker rewrites HTML, CSS, URLs and JavaScript. If the worker is unavailable, the v1 server route takes over.",
    art: <Rewrite />,
  },
];

function Embed() {
  return (
    <>
      <rect x="60" y="39" width="320" height="213" rx="13" />
      <path d="M60 75H380" />
      {[81, 94, 107].map((x) => <circle key={x} cx={x} cy="57" r="3" fill="currentColor" />)}
      <text x="220" y="62">your product</text>
      <g data-part="">
        <rect className={styles.lit} x="85" y="98" width="270" height="129" rx="8" />
        <text x="220" y="165" className={styles.code}>&lt;WormholeFrame /&gt;</text>
        <path className={styles.detail} d="M103 126v-10h10m214 0h10v10M103 199v10h10m214 0h10v-10" />
      </g>
    </>
  );
}

function Tunnel() {
  return (
    <>
      <g className={styles.detail}>
        {Array.from({ length: 21 }, (_, i) => {
          const radius = 32 + (i - 10) ** 2 * 0.66;
          return <ellipse key={i} data-part="" cx={100 + i * 12} cy="140" rx={radius * 0.36} ry={radius} />;
        })}
      </g>
      <path strokeDasharray="3 5" d="M26 140H414" />
      <g data-part="">
        <rect className={styles.lockBackdrop} x="188" y="102" width="64" height="76" rx="15" />
        <path className={styles.lockShackle} d="M207 134v-6a13 13 0 0 1 26 0v6" />
        <rect className={styles.lockBody} x="200" y="132" width="40" height="32" rx="7" />
        <path className={styles.lockKeyhole} d="M218 150a4 4 0 1 1 4 0v6h-4z" />
      </g>
      <text x="88" y="267">Browser</text>
      <text x="352" y="267">Target</text>
    </>
  );
}

function Rewrite() {
  return (
    <>
      {["HTML", "CSS", "JS"].map((label, i) => (
        <g key={label} data-part="">
          <rect x="28" y={52 + i * 65} width="82" height="45" rx="7" />
          <text x="69" y={80 + i * 65}>{label}</text>
          <path d={`M110 ${74 + i * 65} Q145 ${74 + i * 65} 158 139 H250`} fill="none" />
        </g>
      ))}
      <g data-part="">
        <circle cx="185" cy="139" r="33" className={styles.lit} />
        <text x="185" y="145" className={styles.code}>{"{ }"}</text>
      </g>
      <g data-part="">
        <rect x="250" y="45" width="162" height="190" rx="10" />
        <path d="M250 73H412" />
        <rect className={styles.lit} x="269" y="91" width="124" height="62" rx="4" />
        <path strokeWidth="6" strokeLinecap="round" d="M272 176H365M272 191H390M272 206H340" />
      </g>
    </>
  );
}

const ease = [0.22, 0.8, 0.2, 1] as const;

export function SessionWalkthrough() {
  const section = useRef<HTMLElement>(null);
  const stage = useRef<HTMLDivElement>(null);
  const track = useRef<HTMLDivElement>(null);
  const markers = useRef<HTMLElement>(null);

  useEffect(() => {
    const root = section.current!;
    const rail = track.current!;
    const panel = stage.current!;
    const buttons = markers.current!.querySelectorAll("button");
    const scope = scopeMotion(root, (scope) => {
      // Measure the tallest slide in the horizontal layout before pinning.
      root.dataset.pinned = "";
      if (panel.scrollHeight > panel.clientHeight + 1) {
        delete root.dataset.pinned;
        return;
      }

      let active = -1;
      let slide: ReturnType<typeof animate> | undefined;
      const drawings = Array.from(rail.querySelectorAll("svg"), (drawing) =>
        animate(drawing.querySelectorAll("[data-part]"), {
          opacity: [0, 1], x: [14, 0],
        }, { autoplay: false, duration: 0.55, ease, delay: stagger(0.035) }),
      );
      inView(panel, () => drawings[0].play(), { amount: 0.42 });
      scroll((progress) => {
        // Each step has a reading interval. Settle on a full slide even if
        // the wheel stops partway through the transition.
        const position = progress * steps.length;
        const index = Math.min(steps.length - 1, Math.floor(position));
        buttons[index].style.setProperty("--progress", String(position - index));
        if (index === active) return;
        slide?.stop();
        slide = scope.ignore(() => animate(rail, { x: `${-100 * index}%` }, {
          duration: active < 0 ? 0 : 0.72, ease,
        }));
        if (index > 0) drawings[index].play();
        buttons.forEach((button, i) => {
          if (i === index) button.setAttribute("aria-current", "step");
          else {
            button.removeAttribute("aria-current");
            button.style.setProperty("--progress", i < index ? "1" : "0");
          }
        });
        active = index;
      }, { target: root, offset: ["start start", "end end"] });

      return () => {
        slide?.cancel();
        rail.style.removeProperty("transform");
        delete root.dataset.pinned;
      };
    }, { matchMedia: "motion" });

    function resize() {
      if (!root.hasAttribute("data-pinned") || panel.scrollHeight > panel.clientHeight + 1) {
        scope.refresh();
      }
    }
    window.addEventListener("resize", resize);
    return () => {
      window.removeEventListener("resize", resize);
      scope.cancel();
    };
  }, []);

  function go(index: number) {
    const root = section.current!;
    const distance = root.offsetHeight - window.innerHeight;
    const top = root.getBoundingClientRect().top + window.scrollY;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    window.scrollTo({
      top: top + distance * (index + 0.5) / steps.length,
      behavior: reduce ? "auto" : "smooth",
    });
  }

  return (
    <section className={styles.story} aria-labelledby="how-title" ref={section}>
      <div className={styles.stage} ref={stage}>
        <div className={styles.content}>
          <h2 id="how-title">How a session works</h2>
          <nav className={styles.markers} aria-label="Session steps" ref={markers}>
            {steps.map(({ title }, i) => (
              <button key={title} type="button" onClick={() => go(i)}>
                <span>0{i + 1}</span> {title}
              </button>
            ))}
          </nav>
          <div className={styles.viewport}>
            <div className={styles.track} ref={track}>
              {steps.map(({ title, body, lead, art }, i) => (
                <article key={title}>
                  <div className={styles.copy}>
                    <h3>{title}<em>.</em></h3>
                    <p>{lead}</p>
                    <p>{body}</p>
                  </div>
                  <div className={styles.art} aria-hidden="true">
                    <svg viewBox="0 0 440 290">{art}</svg>
                    <span>Fig. 0{i + 1}</span>
                  </div>
                </article>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
