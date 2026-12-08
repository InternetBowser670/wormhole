import {
  ABUSE_CATEGORIES,
  ABUSE_ERROR_MESSAGES,
  type AbuseErrorCode,
  type AbuseFields,
} from "@/lib/abuse-report";
import { prepareAbuseReport } from "@/app/abuse/actions";

export function AbuseReportForm({
  error,
  draft,
}: {
  error?: AbuseErrorCode;
  draft?: AbuseFields | null;
}) {
  const message = error ? ABUSE_ERROR_MESSAGES[error] : "";
  const describedBy = (hintId: string, field: AbuseErrorCode | AbuseErrorCode[]) => {
    const fields = Array.isArray(field) ? field : [field];
    return error && fields.includes(error) ? `${hintId} report-error` : hintId;
  };

  return (
    <section className="section" id="report">
      <h2>Send a report</h2>
      <p>
        Preparing the email does not file the report. Your mail app sends it to
        the address on the next page.
      </p>
      <form className="legal-form" action={prepareAbuseReport}>
        {message ? (
          <p className="form-error" id="report-error" role="alert">
            {message}
          </p>
        ) : null}
        <div className="field">
          <label htmlFor="report-category">Reason</label>
          <select
            id="report-category"
            name="category"
            required
            defaultValue={draft?.category ?? ""}
            aria-invalid={error === "category" ? true : undefined}
            aria-describedby={error === "category" ? "report-error" : undefined}
          >
            <option value="">Choose a reason</option>
            {ABUSE_CATEGORIES.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="report-name">Name</label>
          <input
            id="report-name"
            name="name"
            type="text"
            autoComplete="name"
            maxLength={120}
            defaultValue={draft?.name ?? ""}
            aria-invalid={error === "name" ? true : undefined}
            aria-describedby={error === "name" ? "report-error" : undefined}
          />
        </div>
        <div className="field">
          <label htmlFor="report-email">Email</label>
          <input
            id="report-email"
            name="email"
            type="email"
            inputMode="email"
            autoComplete="email"
            maxLength={200}
            defaultValue={draft?.email ?? ""}
            aria-invalid={error === "email" || error === "email_invalid" ? true : undefined}
            aria-describedby={describedBy("report-email-hint", ["email", "email_invalid"])}
          />
          <p className="field-hint" id="report-email-hint">
            Used only to reply. Leave this blank on a child-safety report if you
            do not want to be contacted. Privacy requests and appeals need an email.
          </p>
        </div>
        <div className="field">
          <label htmlFor="report-page-url">Page URL</label>
          <input
            id="report-page-url"
            name="pageUrl"
            type="url"
            inputMode="url"
            autoComplete="url"
            spellCheck={false}
            defaultValue={draft?.pageUrl ?? ""}
            aria-invalid={error === "pageUrl" ? true : undefined}
            aria-describedby={describedBy("report-page-hint", "pageUrl")}
          />
          <p className="field-hint" id="report-page-hint">
            The address in the browser, including a Wormhole or custom-domain URL.
          </p>
        </div>
        <div className="field">
          <label htmlFor="report-target-url">Target URL</label>
          <input
            id="report-target-url"
            name="targetUrl"
            type="url"
            inputMode="url"
            spellCheck={false}
            defaultValue={draft?.targetUrl ?? ""}
            aria-invalid={error === "targetUrl" ? true : undefined}
            aria-describedby={describedBy("report-target-hint", "targetUrl")}
          />
          <p className="field-hint" id="report-target-hint">
            The site opened through Wormhole, if you know it.
          </p>
        </div>
        <div className="field">
          <label htmlFor="report-when">When it happened</label>
          <input
            id="report-when"
            name="happenedAt"
            type="datetime-local"
            defaultValue={draft?.happenedAt ?? ""}
            aria-invalid={error === "happenedAt" ? true : undefined}
            aria-describedby={error === "happenedAt" ? "report-error" : undefined}
          />
        </div>
        <div className="field">
          <label htmlFor="report-details">What happened</label>
          <textarea
            id="report-details"
            name="details"
            required
            rows={6}
            maxLength={2500}
            defaultValue={draft?.details ?? ""}
            aria-invalid={error === "details" || error === "details_long" ? true : undefined}
            aria-describedby={describedBy("report-details-hint", ["details", "details_long"])}
          />
          <p className="field-hint" id="report-details-hint">
            Say what you saw and when. Include a URL if you have one. Do not attach
            or paste illegal images.
          </p>
        </div>
        <button className="button primary" type="submit">
          Prepare the email
        </button>
      </form>
    </section>
  );
}
