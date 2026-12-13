"use client";

import Lenis from "lenis";
import { animate, hover, inView, scopeMotion, scroll, stagger } from "motion";
import { useEffect, useRef, type ReactNode } from "react";
import styles from "@/app/page.module.css";

const ease = [0.2, 0.8, 0.2, 1] as const;

export function HomeMotion({ children }: { children: ReactNode }) {
  const root = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const home = root.current!;
    const scope = scopeMotion(home, () => {
      // Leave touch inertia, zoom, keyboard navigation and dialogs to the browser.
      const lenis = new Lenis({
        autoRaf: true,
        lerp: 0.14,
        prevent: (node) => node.matches('[role="dialog"], [data-slot="dialog-backdrop"], [popover]'),
      });

      const cover = home.querySelector<HTMLElement>(`.${styles.cover}`)!;
      const coverTop = Math.round(cover.getBoundingClientRect().top + window.scrollY);
      const coverOffset: [`start ${number}px`, "end start"] = [`start ${coverTop}px`, "end start"];
      scroll(
        animate(`.${styles.stars}`, {
          transform: ["translateY(0) scale(1)", "translateY(40%) scale(1.03)"],
        }, { ease: "linear" }),
        { target: cover, offset: coverOffset },
      );
      scroll(
        animate(`.${styles.sky}`, {
          transform: ["translateY(0) scale(1)", "translateY(25%) scale(1.12)"],
        }, { ease: "linear" }),
        { target: cover, offset: coverOffset },
      );
      scroll(
        animate(`.${styles.ridgeBack}`, {
          transform: ["translateY(0)", "translateY(15%)"],
        }, { ease: "linear" }),
        { target: cover, offset: coverOffset },
      );
      scroll(
        animate(`.${styles.ridgeMid}`, {
          transform: ["translateY(0)", "translateY(5%)"],
        }, { ease: "linear" }),
        { target: cover, offset: coverOffset },
      );
      scroll(
        animate(`.${styles.ridgeFront}`, {
          transform: ["translateY(0)", "translateY(-6%)"],
        }, { ease: "linear" }),
        { target: cover, offset: coverOffset },
      );
      scroll(
        animate("#hero-title", {
          opacity: [1, 0],
          transform: ["translateY(0)", "translateY(34%)"],
        }, { ease: "linear" }),
        { target: cover, offset: [`start ${coverTop}px`, "0.52 start"] },
      );

      inView("[data-reveal]", (group) => {
        animate(group.children, {
          opacity: [0, 1],
          transform: ["translateY(26px)", "translateY(0)"],
        }, { duration: 0.68, delay: stagger(0.085), ease });
      });

      hover("#demo", (link) => {
        const arrow = link.querySelector("svg")!;
        animate(arrow, { x: 3, y: -3 }, { type: "spring", stiffness: 380, damping: 20 });
        return () => {
          animate(arrow, { x: 0, y: 0 }, { duration: 0.22, ease });
        };
      });

      inView("[data-draw]", (drawing) => {
        animate(drawing.children, {
          pathLength: [0, 1], opacity: [0, 1],
        }, { duration: 1, delay: stagger(0.018), ease });
      });

      const orbits = home.querySelector<SVGElement>("[data-orbits]")!;
      scroll(
        animate(orbits, { transform: ["rotate(-24deg)", "rotate(48deg)"] }, { ease: "linear" }),
        { target: orbits.parentElement!, offset: ["start end", "end start"] },
      );
      return () => lenis.destroy();
    }, { matchMedia: "motion" });

    return scope.cancel;
  }, []);

  return <div ref={root} className={styles.home}>{children}</div>;
}
