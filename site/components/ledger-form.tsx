"use client";

import { useState, type ReactNode, type SubmitEvent } from "react";

export function LedgerForm({
  id,
  labelledBy,
  message,
  children,
  statusId,
  className,
}: {
  id?: string;
  labelledBy?: string;
  message: string;
  children: ReactNode;
  statusId?: string;
  className?: string;
}) {
  const [status, setStatus] = useState("");

  function onSubmit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    setStatus(message);
  }

  return (
    <form id={id} className={className} aria-labelledby={labelledBy} onSubmit={onSubmit}>
      {children}
      <p className="row-status" id={statusId} aria-live="polite">
        {status}
      </p>
    </form>
  );
}
