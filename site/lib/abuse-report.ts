import { randomBytes } from "node:crypto";
import { CONTACT_EMAIL } from "@/lib/legal";

export const ABUSE_DRAFT_COOKIE = "wh_abuse_draft";
export const ABUSE_DRAFT_MAX_AGE = 60 * 15;

export const ABUSE_CATEGORIES = [
  { value: "child-safety", label: "Child safety" },
  { value: "phishing", label: "Phishing or fraud" },
  { value: "malware", label: "Malware" },
  { value: "copyright", label: "Copyright" },
  { value: "attack", label: "Attack or scanning" },
  { value: "privacy", label: "Privacy request" },
  { value: "appeal", label: "Appeal a suspension" },
  { value: "other", label: "Something else" },
] as const;

export type AbuseCategory = (typeof ABUSE_CATEGORIES)[number]["value"];

export const ABUSE_ERROR_MESSAGES = {
  category: "Choose a reason for the report.",
  details: "Describe what happened in at least one sentence.",
  details_long: "Shorten the description to 2,500 characters.",
  email: "Enter a valid email. Privacy requests and appeals need one so we can reply.",
  email_invalid: "Enter a valid email address.",
  pageUrl: "The page URL must start with http:// or https://.",
  targetUrl: "The target URL must start with http:// or https://.",
  happenedAt: "Enter a date and time, or leave the time blank.",
  name: "Shorten the name to 120 characters.",
} as const;

export type AbuseErrorCode = keyof typeof ABUSE_ERROR_MESSAGES;

export type AbuseFields = {
  category: string;
  name: string;
  email: string;
  pageUrl: string;
  targetUrl: string;
  happenedAt: string;
  details: string;
};

export type AbuseDraft = {
  id: string;
  category: AbuseCategory;
  categoryLabel: string;
  name: string;
  email: string;
  pageUrl: string;
  targetUrl: string;
  happenedAt: string;
  details: string;
  to: string;
  subject: string;
  body: string;
};

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const WHEN_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?$/;

function clean(value: FormDataEntryValue | null, max: number): string {
  if (typeof value !== "string") return "";
  return value.replace(/\r\n/g, "\n").trim().slice(0, max + 1);
}

function httpUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:";
  } catch {
    return false;
  }
}

export function abuseFieldsFromForm(formData: FormData): AbuseFields {
  return {
    category: clean(formData.get("category"), 40),
    name: clean(formData.get("name"), 120),
    email: clean(formData.get("email"), 200),
    pageUrl: clean(formData.get("pageUrl"), 500),
    targetUrl: clean(formData.get("targetUrl"), 500),
    happenedAt: clean(formData.get("happenedAt"), 20),
    details: clean(formData.get("details"), 2500),
  };
}

export function parseAbuseReport(
  formData: FormData,
): { ok: true; draft: AbuseDraft } | { ok: false; error: AbuseErrorCode } {
  const name = clean(formData.get("name"), 121);
  const email = clean(formData.get("email"), 200);
  const categoryValue = clean(formData.get("category"), 40);
  const pageUrl = clean(formData.get("pageUrl"), 500);
  const targetUrl = clean(formData.get("targetUrl"), 500);
  const happenedAt = clean(formData.get("happenedAt"), 20);
  const details = clean(formData.get("details"), 2501);

  const category = ABUSE_CATEGORIES.find((item) => item.value === categoryValue);
  if (!category) return { ok: false, error: "category" };
  if (name.length > 120) return { ok: false, error: "name" };
  if (details.length < 20) return { ok: false, error: "details" };
  if (details.length > 2500) return { ok: false, error: "details_long" };
  if (pageUrl && !httpUrl(pageUrl)) return { ok: false, error: "pageUrl" };
  if (targetUrl && !httpUrl(targetUrl)) return { ok: false, error: "targetUrl" };
  if (happenedAt && !WHEN_RE.test(happenedAt)) return { ok: false, error: "happenedAt" };

  const needsEmail = category.value === "privacy" || category.value === "appeal";
  if (needsEmail && !email) return { ok: false, error: "email" };
  if (email && !EMAIL_RE.test(email)) return { ok: false, error: "email_invalid" };

  const id = `abr_${randomBytes(8).toString("hex")}`;
  const to = CONTACT_EMAIL;
  const subject = `Wormhole report ${id}`;
  const body = [
    `Report id: ${id}`,
    `Category: ${category.label}`,
    `Name: ${name || "(not given)"}`,
    `Email: ${email || "(not given)"}`,
    `Page URL: ${pageUrl || "(not given)"}`,
    `Target URL: ${targetUrl || "(not given)"}`,
    `Time as entered: ${happenedAt || "(not given)"}`,
    "",
    "Details:",
    details,
    "",
  ].join("\n");

  return {
    ok: true,
    draft: {
      id,
      category: category.value,
      categoryLabel: category.label,
      name,
      email,
      pageUrl,
      targetUrl,
      happenedAt,
      details,
      to,
      subject,
      body,
    },
  };
}

type StoredAbuse =
  | { kind: "draft"; draft: AbuseDraft }
  | { kind: "fields"; fields: AbuseFields };

function encodeStored(stored: StoredAbuse): string {
  return Buffer.from(JSON.stringify(stored), "utf8").toString("base64url");
}

export function encodeAbuseDraft(draft: AbuseDraft): string {
  return encodeStored({ kind: "draft", draft });
}

export function encodeAbuseFields(fields: AbuseFields): string {
  return encodeStored({ kind: "fields", fields });
}

function decodeStored(value: string | undefined): StoredAbuse | null {
  if (!value) return null;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
    if (!parsed || typeof parsed !== "object") return null;
    const stored = parsed as Partial<StoredAbuse>;
    if (stored.kind === "draft" && stored.draft && typeof stored.draft === "object") {
      const draft = stored.draft as Partial<AbuseDraft>;
      if (typeof draft.id !== "string" || typeof draft.body !== "string" || typeof draft.to !== "string") {
        return null;
      }
      if (!ABUSE_CATEGORIES.some((item) => item.value === draft.category)) return null;
      return { kind: "draft", draft: draft as AbuseDraft };
    }
    if (stored.kind === "fields" && stored.fields && typeof stored.fields === "object") {
      const fields = stored.fields as Partial<AbuseFields>;
      if (typeof fields.details !== "string" || typeof fields.category !== "string") return null;
      return { kind: "fields", fields: fields as AbuseFields };
    }
    return null;
  } catch {
    return null;
  }
}

export function decodeAbuseDraft(value: string | undefined): AbuseDraft | null {
  const stored = decodeStored(value);
  return stored?.kind === "draft" ? stored.draft : null;
}

export function decodeAbuseFields(value: string | undefined): AbuseFields | null {
  const stored = decodeStored(value);
  if (!stored) return null;
  if (stored.kind === "fields") return stored.fields;
  const draft = stored.draft;
  return {
    category: draft.category,
    name: draft.name,
    email: draft.email,
    pageUrl: draft.pageUrl,
    targetUrl: draft.targetUrl,
    happenedAt: draft.happenedAt,
    details: draft.details,
  };
}

export function abuseMailto(draft: AbuseDraft): { href: string; truncated: boolean } {
  const limit = 1500;
  const truncated = draft.body.length > limit;
  const body = truncated
    ? `${draft.body.slice(0, limit)}\n\n[The email link cut the report short. Paste the full report from the page.]`
    : draft.body;
  const href = `mailto:${draft.to}?subject=${encodeURIComponent(draft.subject)}&body=${encodeURIComponent(body)}`;
  return { href, truncated };
}
