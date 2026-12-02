// Storage key matches the boot script in app/layout.tsx.
export const THEME_KEY = "color-scheme";

type Scheme = "light" | "dark";

const listeners = new Set<() => void>();

export function readStored(): Scheme | null {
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

export function systemScheme(): Scheme {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function renderedScheme(): Scheme {
  return readStored() ?? systemScheme();
}

export function applyMeta(content: Scheme | "light dark") {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", content);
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

export function toggleTheme(next: Scheme) {
  const system = systemScheme();
  try {
    if (next === system) {
      localStorage.removeItem(THEME_KEY);
      applyMeta("light dark");
    } else {
      localStorage.setItem(THEME_KEY, next);
      applyMeta(next);
    }
  } catch {
    applyMeta(next);
  }
  for (const listener of listeners) {
    listener();
  }
}
