"use client";

import { useEffect, useId, useState, type FormEvent } from "react";

const statuses = {
  new: "New",
  "in-review": "In review",
  resolved: "Resolved",
  dismissed: "Dismissed",
};
type FeedbackStatus = keyof typeof statuses;
type Priority = "low" | "normal" | "high";

type Report = {
  id: string;
  category: "bug" | "idea" | "other";
  title: string;
  message: string;
  email: string;
  source: "api" | "mcp";
  status: FeedbackStatus;
  priority: Priority;
  createdAt: number;
};
type FeedbackPage = { reports: Report[]; nextCursor: string | null };

const categories = { bug: "Bug report", idea: "Feature idea", other: "Other feedback" };
const receivedDate = new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeStyle: "short" });

async function requestFeedback<T>(origin: string, query: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(`${origin}/dashboard/feedback${query}`, {
    ...options,
    credentials: "include",
    cache: "no-store",
    headers: { Accept: "application/json" },
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "The feedback request failed.");
  return result;
}

function FeedbackReport({
  report,
  origin,
  csrf,
  onSaved,
}: {
  report: Report;
  origin: string;
  csrf: string;
  onSaved: (report: Report) => void;
}) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const statusId = useId();
  const priorityId = useId();

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const status = fields.get("status") as FeedbackStatus;
    const priority = fields.get("priority") as Priority;
    setPending(true);
    setError("");
    try {
      await requestFeedback(origin, "", {
        method: "POST",
        body: new URLSearchParams({ csrf, id: report.id, status, priority }),
      });
      onSaved({ ...report, status, priority });
    } catch (error) {
      setError(error instanceof Error ? error.message : "Could not save feedback triage.");
    } finally {
      setPending(false);
    }
  }

  return (
    <details className="surface-card feedback-report">
      <summary>
        <strong>{report.title}</strong>
        <span className="aside">
          {categories[report.category]} · {statuses[report.status]} · {report.priority} priority
        </span>
      </summary>
      <div className="dash-form">
        <p className="feedback-message">{report.message}</p>
        <p className="aside">
          <code>{report.id}</code> · {report.source === "mcp" ? "MCP" : "Form / HTTP API"} ·{" "}
          <time dateTime={new Date(report.createdAt).toISOString()}>{receivedDate.format(report.createdAt)}</time>
        </p>
        {report.email && <p className="aside">Contact email <code>{report.email}</code></p>}
        <form className="feedback-controls" method="post" onSubmit={save} aria-label={`Triage ${report.title}`}>
          <div className="feedback-field">
            <label htmlFor={statusId}>Status</label>
            <select id={statusId} name="status" defaultValue={report.status} disabled={pending}>
              {Object.entries(statuses).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </div>
          <div className="feedback-field">
            <label htmlFor={priorityId}>Priority</label>
            <select id={priorityId} name="priority" defaultValue={report.priority} disabled={pending}>
              <option value="low">Low</option>
              <option value="normal">Normal</option>
              <option value="high">High</option>
            </select>
          </div>
          <button className="button compact" type="submit" disabled={pending}>
            {pending ? "Saving…" : "Save triage"}
          </button>
        </form>
        {error && <p role="alert">{error}</p>}
      </div>
    </details>
  );
}

function FeedbackQueue({ origin, csrf, status }: { origin: string; csrf: string; status: string }) {
  const [reports, setReports] = useState<Report[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const query = `?status=${encodeURIComponent(status)}`;

  useEffect(() => {
    const controller = new AbortController();
    requestFeedback<FeedbackPage>(origin, query, { signal: controller.signal })
      .then((page) => {
        setReports(page.reports);
        setCursor(page.nextCursor);
      })
      .catch((error: Error) => {
        if (!controller.signal.aborted) setError(error.message);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [origin, query]);

  async function loadMore() {
    if (!cursor || loadingMore) return;
    setLoadingMore(true);
    setError("");
    try {
      const page = await requestFeedback<FeedbackPage>(origin, `${query}&cursor=${encodeURIComponent(cursor)}`);
      setReports((current) => [...current, ...page.reports]);
      setCursor(page.nextCursor);
    } catch (error) {
      setError(error instanceof Error ? error.message : "Could not load more reports.");
    } finally {
      setLoadingMore(false);
    }
  }

  function update(next: Report) {
    setNotice(`Saved ${next.id} as ${statuses[next.status]}.`);
    setReports((current) => status && next.status !== status
      ? current.filter((report) => report.id !== next.id)
      : current.map((report) => report.id === next.id ? next : report));
  }

  return (
    <div className="dash-form">
      {error && <p role="alert">{error}</p>}
      {loading && <p role="status">Loading feedback…</p>}
      {!loading && !error && reports.length === 0 && <p>No reports match this filter.</p>}
      <p className={notice ? "aside" : "feedback-empty-notice"} role="status">{notice}</p>
      {reports.map((report) => (
        <FeedbackReport key={report.id} report={report} origin={origin} csrf={csrf} onSaved={update} />
      ))}
      {cursor && (
        <div className="actions">
          <button className="button" type="button" disabled={loadingMore} onClick={() => void loadMore()}>
            {loadingMore ? "Loading…" : "Load more"}
          </button>
        </div>
      )}
    </div>
  );
}

export function FeedbackTriage({ origin, csrf }: { origin: string; csrf: string }) {
  const [status, setStatus] = useState("");
  const [revision, setRevision] = useState(0);
  const filterId = useId();
  return (
    <section className="section" id="feedback-triage" aria-labelledby="feedback-triage-heading">
      <div className="section-head">
        <h2 id="feedback-triage-heading">Feedback triage</h2>
      </div>
      <div className="feedback-controls">
        <div className="feedback-field">
          <label htmlFor={filterId}>Filter by status</label>
          <select id={filterId} value={status} onChange={(event) => setStatus(event.target.value)}>
            <option value="">All statuses</option>
            {Object.entries(statuses).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
        <button className="button compact" type="button" onClick={() => setRevision((current) => current + 1)}>
          Refresh feedback
        </button>
      </div>
      <FeedbackQueue key={`${origin}:${status}:${revision}`} origin={origin} csrf={csrf} status={status} />
    </section>
  );
}
