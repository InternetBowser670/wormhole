import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { cookies } from "next/headers";
import { SITE_ORIGIN } from "@/lib/api-error";
import { ABUSE_DRAFT_COOKIE, abuseMailto, decodeAbuseDraft, type AbuseDraft } from "@/lib/abuse-report";

function ReadyReport({ draft }: { draft: AbuseDraft }) {
  const mailto = abuseMailto(draft);
  return (
    <section className="section">
      <h2>Send {draft.id}</h2>
      <p>
        Reason: {draft.categoryLabel}. To: {draft.to}.
      </p>
      <div className="actions">
        <a className="button primary" href={mailto.href}>
          Email this report
        </a>
        <Link className="button" href="/abuse#report">
          Edit the report
        </Link>
      </div>
      {mailto.truncated ? (
        <p className="field-hint" id="report-truncated">
          The email link includes the start of the report. Paste the full report
          below if the message looks cut off.
        </p>
      ) : null}
      <div className="field">
        <label htmlFor="report-body">Full report</label>
        <textarea
          id="report-body"
          className="report-draft"
          readOnly
          rows={14}
          defaultValue={draft.body}
          aria-describedby={mailto.truncated ? "report-truncated" : undefined}
        />
      </div>
    </section>
  );
}

export const metadata: Metadata = {
  title: "Email this report",
  description: "Send the prepared Wormhole abuse or privacy report from your email app.",
  alternates: { canonical: `${SITE_ORIGIN}/abuse/ready` },
  robots: { index: false, follow: false },
};

async function SavedReport() {
  const jar = await cookies();
  const draft = decodeAbuseDraft(jar.get(ABUSE_DRAFT_COOKIE)?.value);

  return (
    <>
      <header className="page-head">
        <p className="eyebrow">Hosted service</p>
        <h1>Email this report</h1>
        {draft ? (
          <p className="lede">
            The report is filed when {draft.to} receives this message. It stays
            on this page for 15 minutes.
          </p>
        ) : (
          <p className="lede">
            There is no report waiting. Prepare one from the report form.
          </p>
        )}
      </header>
      {draft ? (
        <ReadyReport draft={draft} />
      ) : (
        <p>
          <Link href="/abuse#report">Return to the report form</Link>
        </p>
      )}
    </>
  );
}

export default function AbuseReadyPage() {
  return (
    <div className="container">
      <article className="stack legal-doc">
        <Suspense
          fallback={
            <header className="page-head">
              <p className="eyebrow">Hosted service</p>
              <h1>Email this report</h1>
              <p className="lede" aria-busy="true">
                Opening the saved report.
              </p>
            </header>
          }
        >
          <SavedReport />
        </Suspense>
      </article>
    </div>
  );
}
