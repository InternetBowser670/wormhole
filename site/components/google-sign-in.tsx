"use client";

import { useState } from "react";

export function GoogleSignIn({ origin }: { origin: string }) {
  const [note, setNote] = useState("");

  if (origin) {
    return (
      <a className="button primary" href={`${origin}/auth/google`}>
        Sign in with Google
      </a>
    );
  }

  return (
    <>
      <button
        className="button primary"
        type="button"
        onClick={() => {
          setNote("This site does not call a server yet.");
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
