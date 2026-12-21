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

const COPY_SVG = `<svg class="icon" viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M10.5 5.5V3.75A1.25 1.25 0 0 0 9.25 2.5h-5.5A1.25 1.25 0 0 0 2.5 3.75v5.5a1.25 1.25 0 0 0 1.25 1.25H5.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>`;
const CHECK_SVG = `<svg class="icon" viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path d="M3.5 8.25 6.5 11.25 12.5 4.75" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

function setCopyButtonContent(btn: HTMLButtonElement, label: string, copied: boolean) {
  btn.innerHTML = `${copied ? CHECK_SVG : COPY_SVG}<span>${label}</span>`;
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

      const labelWrap = document.createElement("div");
      labelWrap.className = "doc-code-title-wrap";

      const label = document.createElement("span");
      label.className = "doc-code-label";
      label.textContent = title ? title : lang.toUpperCase();

      labelWrap.appendChild(label);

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
      setCopyButtonContent(btn, "Copy", false);

      let timer: number | undefined;
      const onClick = async () => {
        const text = pre.textContent ?? "";
        const ok = await copyText(text);
        setCopyButtonContent(btn, ok ? "Copied" : "Failed", ok);
        btn.dataset.copied = ok ? "true" : "false";
        if (timer) window.clearTimeout(timer);
        timer = window.setTimeout(() => {
          setCopyButtonContent(btn, "Copy", false);
          delete btn.dataset.copied;
        }, 1800);
      };
      btn.addEventListener("click", onClick);
      cleanups.push(() => {
        btn.removeEventListener("click", onClick);
        if (timer) window.clearTimeout(timer);
      });

      right.appendChild(btn);
      bar.appendChild(labelWrap);
      bar.appendChild(right);

      pre.parentNode?.insertBefore(wrapper, pre);
      wrapper.appendChild(bar);
      wrapper.appendChild(pre);
    });

    // Wire up Copy prompt buttons inside :::prompt blocks
    const promptButtons = root.querySelectorAll<HTMLButtonElement>('[data-copy-prompt="true"]');
    promptButtons.forEach((btn) => {
      setCopyButtonContent(btn, "Copy prompt", false);
      let timer: number | undefined;
      const onClick = async () => {
        const card = btn.closest<HTMLElement>('[data-doc-prompt="true"]');
        const code = card?.querySelector(".doc-prompt-body code");
        const text = code?.textContent ?? "";
        const ok = await copyText(text);
        setCopyButtonContent(btn, ok ? "Copied prompt" : "Copy failed", ok);
        btn.dataset.copied = ok ? "true" : "false";
        if (timer) window.clearTimeout(timer);
        timer = window.setTimeout(() => {
          setCopyButtonContent(btn, "Copy prompt", false);
          delete btn.dataset.copied;
        }, 2000);
      };
      btn.addEventListener("click", onClick);
      cleanups.push(() => {
        btn.removeEventListener("click", onClick);
        if (timer) window.clearTimeout(timer);
      });
    });

    // Persist GFM task list checkbox toggles in localStorage per page
    const taskCheckboxes = root.querySelectorAll<HTMLInputElement>(
      '.task-list-item input[type="checkbox"]',
    );
    taskCheckboxes.forEach((checkbox, idx) => {
      const storageKey = `wh-doc-check:${window.location.pathname}:${idx}`;
      try {
        const saved = window.localStorage.getItem(storageKey);
        if (saved === "1") checkbox.checked = true;
        else if (saved === "0") checkbox.checked = false;
      } catch {
      }
      checkbox.disabled = false;
      const item = checkbox.closest<HTMLElement>(".task-list-item");
      const syncItemState = () => {
        item?.classList.toggle("is-checked", checkbox.checked);
        try {
          window.localStorage.setItem(storageKey, checkbox.checked ? "1" : "0");
        } catch {
        }
      };
      syncItemState();
      checkbox.addEventListener("change", syncItemState);
      cleanups.push(() => {
        checkbox.removeEventListener("change", syncItemState);
      });
    });

    // Wire up multi-language tab groups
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
