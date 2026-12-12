// Storage key matches the boot script in app/layout.tsx.
export const THEME_KEY = "color-scheme";

export type ResolvedScheme = "light" | "dark";

const listeners = new Set<() => void>();

export function readStored(): "light" | "dark" | null {
  try {
    const value = localStorage.getItem(THEME_KEY);
    if (value === "light" || value === "dark") {
      return value;
    }
    return null;
  } catch {
    return null;
  }
}

export function renderedScheme(): ResolvedScheme {
  return document.documentElement.dataset.theme === "light" ? "light" : "dark";
}

export function applyMeta(content: ResolvedScheme) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", content);
  }
  document.documentElement.dataset.theme = content;
}

export function subscribeTheme(onChange: () => void) {
  const onStorage = (event: StorageEvent) => {
    if (event.key !== THEME_KEY && event.key !== null) {
      return;
    }
    applyMeta(readStored() ?? "dark");
    onChange();
  };
  window.addEventListener("storage", onStorage);
  listeners.add(onChange);
  return () => {
    window.removeEventListener("storage", onStorage);
    listeners.delete(onChange);
  };
}

export function setThemePreference(next: ResolvedScheme) {
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch {
    // The selection still works on this page if storage is unavailable.
  }
  applyMeta(next);
  for (const listener of listeners) {
    listener();
  }
}

export function toggleTheme(next?: ResolvedScheme) {
  const target: ResolvedScheme = next ?? (renderedScheme() === "dark" ? "light" : "dark");
  setThemePreference(target);
}
