"use client";

import { useEffect, useSyncExternalStore } from "react";
import { Switch, SwitchThumb } from "@ui-sdk/react/switch";
import { applyMeta, readStored, renderedScheme, subscribeTheme, toggleTheme } from "@/lib/theme";

function getSnapshot() {
  return renderedScheme();
}

function getServerSnapshot() {
  return "light" as const;
}

export function ThemeToggle() {
  const scheme = useSyncExternalStore(subscribeTheme, getSnapshot, getServerSnapshot);

  useEffect(() => {
    applyMeta(readStored() ?? "light dark");
  }, []);

  return (
    <label className="theme-toggle">
      Dark theme
      <Switch
        checked={scheme === "dark"}
        onCheckedChange={(next) => {
          toggleTheme(next ? "dark" : "light");
        }}
      >
        <SwitchThumb />
      </Switch>
    </label>
  );
}
