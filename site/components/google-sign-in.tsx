"use client";

import { useState } from "react";
import { authStartUrl } from "@/lib/dashboard";

export function GoogleSignIn({
  origin,
  nextPath = "/dashboard",
  disabled = false,
}: {
  origin: string;
  nextPath?: "/dashboard" | "/admin" | "/demo";
  disabled?: boolean;
}) {
  const [note, setNote] = useState("");

  if (origin && !disabled) {
    return (
      <a className="button primary" href={authStartUrl(origin, nextPath)}>
        Sign in with Google
      </a>
    );
  }

  return (
    <>
      <button
        className="button primary"
        type="button"
        disabled={disabled}
        onClick={() => {
          setNote(
            disabled
              ? "Google sign-in is not configured on this server."
              : "No Wormhole backend origin is configured.",
          );
        }}
      >
        Sign in with Google
      </button>
      <p className="row-status" aria-live="polite">
        {note}
      </p>
    </>
  );
}
