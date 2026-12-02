// Storage key matches the boot script in app/layout.tsx.
export const THEME_KEY = "color-scheme";

export type ThemePreference = "system" | "light" | "dark";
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

export function readPreference(): ThemePreference {
  return readStored() ?? "system";
}

export function systemScheme(): ResolvedScheme {
  if (typeof window === "undefined") {
    return "light";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function renderedScheme(): ResolvedScheme {
  return readStored() ?? systemScheme();
}

export function applyMeta(content: ResolvedScheme | "light dark") {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", content);
  }
  if (content === "light" || content === "dark") {
    document.documentElement.dataset.theme = content;
  } else {
    delete document.documentElement.dataset.theme;
  }
}

export function subscribeTheme(onChange: () => void) {
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  const onMedia = () => onChange();
  const onStorage = (event: StorageEvent) => {
    if (event.key !== THEME_KEY && event.key !== null) {
      return;
    }
    applyMeta(readStored() ?? "light dark");
    onChange();
  };
  media.addEventListener("change", onMedia);
  window.addEventListener("storage", onStorage);
  listeners.add(onChange);
  return () => {
    media.removeEventListener("change", onMedia);
    window.removeEventListener("storage", onStorage);
    listeners.delete(onChange);
  };
}

export function setThemePreference(next: ThemePreference) {
  try {
    if (next === "system") {
      localStorage.removeItem(THEME_KEY);
      applyMeta("light dark");
    } else {
      localStorage.setItem(THEME_KEY, next);
      applyMeta(next);
    }
  } catch {
    applyMeta(next === "system" ? "light dark" : next);
  }
  for (const listener of listeners) {
    listener();
  }
}

export function toggleTheme(next?: ResolvedScheme) {
  const target: ResolvedScheme = next ?? (renderedScheme() === "dark" ? "light" : "dark");
  setThemePreference(target);
}
