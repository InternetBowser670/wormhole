"use client";

import { useEffect, useRef } from "react";

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(area);
      return ok;
    } catch {
      return false;
    }
  }
}

export function DocsContent({ html }: { html: string }) {
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const root = containerRef.current;
    if (!root) return;

    const cleanups: Array<() => void> = [];

    // 1. Enhance Shiki code blocks with header bar + Copy button
    const codePres = root.querySelectorAll<HTMLPreElement>("pre.shiki");
    codePres.forEach((pre) => {
      if (pre.parentElement?.classList.contains("doc-code-frame")) return;

      const wrapper = document.createElement("div");
      wrapper.className = "doc-code-frame";

      const bar = document.createElement("div");
      bar.className = "doc-code-bar";

      const title = pre.getAttribute("data-title");
      const lang = pre.getAttribute("data-language") || "text";

      const label = document.createElement("span");
      label.className = "doc-code-label";
      label.textContent = title ? title : lang.toUpperCase();

      const right = document.createElement("div");
      right.className = "doc-code-actions";

      if (title) {
        const langPill = document.createElement("span");
        langPill.className = "doc-code-lang";
        langPill.textContent = lang;
        right.appendChild(langPill);
      }

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "doc-copy-btn";
      btn.textContent = "Copy";

      let timer: number | undefined;
      const onClick = async () => {
        const text = pre.textContent ?? "";
        const ok = await copyText(text);
        btn.textContent = ok ? "Copied" : "Failed";
        btn.dataset.copied = ok ? "true" : "false";
        if (timer) window.clearTimeout(timer);
        timer = window.setTimeout(() => {
          btn.textContent = "Copy";
          delete btn.dataset.copied;
        }, 1800);
      };
      btn.addEventListener("click", onClick);
      cleanups.push(() => {
        btn.removeEventListener("click", onClick);
        if (timer) window.clearTimeout(timer);
      });

      right.appendChild(btn);
      bar.appendChild(label);
      bar.appendChild(right);

      pre.parentNode?.insertBefore(wrapper, pre);
      wrapper.appendChild(bar);
      wrapper.appendChild(pre);
    });

    // 2. Wire up Copy prompt buttons inside :::prompt blocks
    const promptButtons = root.querySelectorAll<HTMLButtonElement>('[data-copy-prompt="true"]');
    promptButtons.forEach((btn) => {
      let timer: number | undefined;
      const onClick = async () => {
        const card = btn.closest<HTMLElement>('[data-doc-prompt="true"]');
        const code = card?.querySelector(".doc-prompt-body code");
        const text = code?.textContent ?? "";
        const ok = await copyText(text);
        btn.textContent = ok ? "Copied prompt" : "Copy failed";
        btn.dataset.copied = ok ? "true" : "false";
        if (timer) window.clearTimeout(timer);
        timer = window.setTimeout(() => {
          btn.textContent = "Copy prompt";
          delete btn.dataset.copied;
        }, 2000);
      };
      btn.addEventListener("click", onClick);
      cleanups.push(() => {
        btn.removeEventListener("click", onClick);
        if (timer) window.clearTimeout(timer);
      });
    });

    // 3. Wire up multi-language tab groups
    const tabGroups = root.querySelectorAll<HTMLElement>('[data-doc-tabs="true"]');
    tabGroups.forEach((group) => {
      const buttons = Array.from(group.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
      const panels = Array.from(group.querySelectorAll<HTMLElement>('[role="tabpanel"]'));

      const activate = (index: number, moveFocus: boolean) => {
        buttons.forEach((button, idx) => {
          const active = idx === index;
          button.setAttribute("aria-selected", active ? "true" : "false");
          button.tabIndex = active ? 0 : -1;
          if (active && moveFocus) button.focus();
        });
        panels.forEach((panel, idx) => {
          panel.hidden = idx !== index;
        });
      };

      buttons.forEach((button, idx) => {
        const onClick = () => activate(idx, false);
        const onKeyDown = (event: KeyboardEvent) => {
          if (event.key === "ArrowRight") {
            event.preventDefault();
            activate((idx + 1) % buttons.length, true);
          } else if (event.key === "ArrowLeft") {
            event.preventDefault();
            activate((idx - 1 + buttons.length) % buttons.length, true);
          } else if (event.key === "Home") {
            event.preventDefault();
            activate(0, true);
          } else if (event.key === "End") {
            event.preventDefault();
            activate(buttons.length - 1, true);
          }
        };
        button.addEventListener("click", onClick);
        button.addEventListener("keydown", onKeyDown);
        cleanups.push(() => {
          button.removeEventListener("click", onClick);
          button.removeEventListener("keydown", onKeyDown);
        });
      });
    });

    return () => {
      cleanups.forEach((fn) => fn());
    };
  }, [html]);

  return (
    <div
      ref={containerRef}
      className="doc-prose"
      dangerouslySetInnerHTML={{ __html: html }}
    />
  );
}
