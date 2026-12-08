"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import {
  ABUSE_DRAFT_COOKIE,
  ABUSE_DRAFT_MAX_AGE,
  abuseFieldsFromForm,
  encodeAbuseDraft,
  encodeAbuseFields,
  parseAbuseReport,
} from "@/lib/abuse-report";

export async function prepareAbuseReport(formData: FormData) {
  const secure = (await headers()).get("x-forwarded-proto") === "https";
  const jar = await cookies();
  const parsed = parseAbuseReport(formData);
  jar.set(ABUSE_DRAFT_COOKIE, parsed.ok ? encodeAbuseDraft(parsed.draft) : encodeAbuseFields(abuseFieldsFromForm(formData)), {
    httpOnly: true,
    sameSite: "lax",
    maxAge: ABUSE_DRAFT_MAX_AGE,
    path: "/abuse",
    secure,
  });
  if (!parsed.ok) {
    redirect(`/abuse?error=${parsed.error}#report`);
  }
  redirect("/abuse/ready");
}
