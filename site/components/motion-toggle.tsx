"use client";

import { useState } from "react";

export function MotionToggle() {
  const [paused, setPaused] = useState(false);

  function toggle() {
    const next = !paused;
    setPaused(next);
    document.documentElement.toggleAttribute("data-motion-paused", next);
  }

  return (
    <button type="button" className="motion-toggle" onClick={toggle}>
      {paused ? "Play motion" : "Pause motion"}
    </button>
  );
}
