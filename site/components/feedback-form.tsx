"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { CONTACT_EMAIL } from "@/lib/legal";

export function FeedbackForm({ origin }: { origin: string }) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [receipt, setReceipt] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const fields = Object.fromEntries(new FormData(form));
    setError("");
    const encoder = new TextEncoder();
    if (encoder.encode(String(fields.title).trim()).length > 160 ||
        encoder.encode(String(fields.message).trim()).length > 8000) {
      setError("Shorten your title or message. Some characters use more than one byte.");
      return;
    }
    if (!origin) {
      setError("The feedback service origin is not configured.");
      return;
    }
    setPending(true);
    try {
      const response = await fetch(`${origin}/v1/feedback`, {
        method: "POST",
        credentials: "omit",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(fields),
      });
      const result = await response.json();
      if (!response.ok || typeof result.id !== "string") {
        throw new Error(result.message || "Feedback could not be submitted.");
      }
      setReceipt(result.id);
      form.reset();
    } catch (error) {
      setError(error instanceof Error && !(error instanceof TypeError || error instanceof SyntaxError)
        ? error.message : "Could not reach the feedback service. Try again.");
    } finally {
      setPending(false);
    }
  }

  return (
    <section className="surface-card feedback-form-card" aria-label="Feedback form">
      <p className="aside">
        Need integration help or have a broken site? Email{" "}
        <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a>. For abuse or privacy requests,
        use <Link href="/abuse">Report abuse</Link>.
      </p>
      {receipt ? (
        <div className="dash-form">
          <h2>Feedback received</h2>
          <p role="status">Your reference is <code>{receipt}</code>.</p>
          <div className="actions">
            <button className="button" type="button" onClick={() => setReceipt("")}>
              Send more feedback
            </button>
          </div>
        </div>
      ) : (
        <form className="dash-form" method="post" onSubmit={submit} aria-busy={pending}>
          <label htmlFor="feedback-category">Category</label>
          <select id="feedback-category" name="category" defaultValue="" required disabled={pending}>
            <option value="" disabled>Choose a category</option>
            <option value="bug">Bug report</option>
            <option value="idea">Feature idea</option>
            <option value="other">Other feedback</option>
          </select>
          <label htmlFor="feedback-title">Title</label>
          <input id="feedback-title" name="title" required maxLength={160} disabled={pending} />
          <label htmlFor="feedback-message">Details</label>
          <textarea id="feedback-message" name="message" rows={7} required maxLength={8000}
            aria-describedby="feedback-help" disabled={pending} />
          <p id="feedback-help" className="aside">
            For a bug, include what you did and what happened. Leave out passwords, API keys, and browse tokens.
          </p>
          <label htmlFor="feedback-email">Email (optional)</label>
          <input id="feedback-email" name="email" type="email" autoComplete="email" maxLength={254}
            aria-describedby="feedback-contact" disabled={pending} />
          <p id="feedback-contact" className="aside">
            Leave an email if you’re open to a follow-up. For abuse or privacy requests, use <Link href="/abuse">Report abuse</Link>.
          </p>
          {error && <p role="alert">{error}</p>}
          <div className="actions">
            <button className="button primary" type="submit" disabled={pending}>
              {pending ? "Sending…" : "Send feedback"}
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
