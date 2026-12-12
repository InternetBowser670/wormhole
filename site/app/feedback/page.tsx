import type { Metadata } from "next";
import { FeedbackForm } from "@/components/feedback-form";
import { backendOrigin } from "@/lib/dashboard";

export const metadata: Metadata = {
  title: "Send feedback",
  description: "Report a Wormhole bug or suggest an improvement.",
};

export default function FeedbackPage() {
  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <h1>Send feedback</h1>
          <p className="lede">Report a bug or suggest an improvement to Wormhole.</p>
        </header>
        <FeedbackForm origin={backendOrigin()} />
      </article>
    </div>
  );
}
