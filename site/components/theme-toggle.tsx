"use client";

import { useCallback, useEffect, useRef, useSyncExternalStore } from "react";
import { flushSync } from "react-dom";
import { MoonIcon, SunIcon } from "@/components/icons";
import {
  applyMeta,
  readStored,
  renderedScheme,
  setThemePreference,
  subscribeTheme,
  type ResolvedScheme,
} from "@/lib/theme";

function getSnapshot(): ResolvedScheme {
  return renderedScheme();
}

function getServerSnapshot(): ResolvedScheme {
  return "light";
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  if (target.isContentEditable) {
    return true;
  }
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

function getCircleClipPaths(
  cx: number,
  cy: number,
  maxRadius: number,
  viewportWidth: number,
  viewportHeight: number,
): [string, string] {
  const toX = (x: number) => `${(x / viewportWidth) * 100}%`;
  const toY = (y: number) => `${(y / viewportHeight) * 100}%`;
  const point = `${toX(cx)} ${toY(cy)}`;
  // Percentage radii in circle() resolve against hypot(w, h) / sqrt(2).
  const toRadius = (r: number) =>
    `${(r / (Math.hypot(viewportWidth, viewportHeight) / Math.SQRT2)) * 100}%`;

  return [`circle(0% at ${point})`, `circle(${toRadius(maxRadius)} at ${point})`];
}

export function ThemeToggle() {
  const scheme = useSyncExternalStore(
    subscribeTheme,
    getSnapshot,
    getServerSnapshot,
  );
  const buttonRef = useRef<HTMLButtonElement>(null);
  const isTransitioningRef = useRef(false);

  const switchWithTransition = useCallback(() => {
    const root = document.documentElement;
    if (isTransitioningRef.current || root.dataset.themeVt === "active") {
      return;
    }

    const next: ResolvedScheme = renderedScheme() === "dark" ? "light" : "dark";
    const applyNext = () => {
      setThemePreference(next);
    };

    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (
      reducedMotion ||
      typeof document.startViewTransition !== "function"
    ) {
      applyNext();
      return;
    }

    const viewportWidth = window.innerWidth;
    const viewportHeight = window.innerHeight;
    const button = buttonRef.current;

    let x = viewportWidth / 2;
    let y = viewportHeight / 2;
    if (button) {
      const rect = button.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        x = rect.left + rect.width / 2;
        y = rect.top + rect.height / 2;
      }
    }

    const maxRadius = Math.hypot(
      Math.max(x, viewportWidth - x),
      Math.max(y, viewportHeight - y),
    );
    const clipPath = getCircleClipPaths(
      x,
      y,
      maxRadius,
      viewportWidth,
      viewportHeight,
    );

    const duration = 500;
    root.dataset.themeVt = "active";
    root.style.setProperty("--theme-vt-clip-from", clipPath[0]);

    const cleanup = () => {
      isTransitioningRef.current = false;
      delete root.dataset.themeVt;
      root.style.removeProperty("--theme-vt-clip-from");
    };

    isTransitioningRef.current = true;
    const transition = document.startViewTransition(() => {
      flushSync(applyNext);
    });

    if (typeof transition?.finished?.finally === "function") {
      transition.finished.finally(cleanup).catch(() => {});
    } else {
      cleanup();
    }

    const ready = transition?.ready;
    if (ready && typeof ready.then === "function") {
      ready
        .then(() => {
          root.animate(
            { clipPath },
            {
              duration,
              easing: "cubic-bezier(0.22, 1, 0.36, 1)",
              fill: "forwards",
              pseudoElement: "::view-transition-new(root)",
            },
          );
        })
        .catch(() => {});
    }
  }, []);

  useEffect(() => {
    applyMeta(readStored() ?? "light dark");

    function onKeyDown(event: KeyboardEvent) {
      if (
        event.defaultPrevented ||
        event.metaKey ||
        event.ctrlKey ||
        event.altKey ||
        event.repeat
      ) {
        return;
      }
      if (event.key.toLowerCase() !== "d") {
        return;
      }
      if (isEditableTarget(event.target)) {
        return;
      }
      switchWithTransition();
    }

    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [switchWithTransition]);

  const isDark = scheme === "dark";

  return (
    <button
      ref={buttonRef}
      type="button"
      className="theme-toggle-btn"
      onClick={switchWithTransition}
      aria-label={isDark ? "Switch to light theme" : "Switch to dark theme"}
      aria-pressed={isDark}
      title={isDark ? "Switch to light theme (D)" : "Switch to dark theme (D)"}
    >
      <span className="theme-icon-wrap" aria-hidden="true">
        {isDark ? <SunIcon /> : <MoonIcon />}
      </span>
      <kbd className="theme-kbd" aria-hidden="true">
        D
      </kbd>
    </button>
  );
}
