import type { Metadata } from "next";
import { Suspense } from "react";
import { cookies } from "next/headers";
import { AbuseReportForm } from "@/components/abuse-report-form";
import { LegalDocument } from "@/components/legal-document";
import { SITE_ORIGIN } from "@/lib/api-error";
import {
  ABUSE_DRAFT_COOKIE,
  ABUSE_ERROR_MESSAGES,
  type AbuseErrorCode,
  decodeAbuseFields,
} from "@/lib/abuse-report";
import { abuseDocument } from "@/lib/legal";

export const metadata: Metadata = {
  title: "Report abuse",
  description: abuseDocument.description,
  alternates: { canonical: `${SITE_ORIGIN}/abuse` },
};

function isErrorCode(value: string | undefined): value is AbuseErrorCode {
  return typeof value === "string" && value in ABUSE_ERROR_MESSAGES;
}

async function AbuseReport({
  searchParams,
}: {
  searchParams: Promise<{ error?: string }>;
}) {
  const { error: rawError } = await searchParams;
  const error = isErrorCode(rawError) ? rawError : undefined;
  const jar = await cookies();
  const draft = decodeAbuseFields(jar.get(ABUSE_DRAFT_COOKIE)?.value);
  return <AbuseReportForm error={error} draft={draft} />;
}

export default function AbusePage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string }>;
}) {
  return (
    <div className="container">
      <LegalDocument doc={abuseDocument} extraToc={[{ id: "report", title: "Send a report" }]}>
        <Suspense fallback={<AbuseReportForm />}>
          <AbuseReport searchParams={searchParams} />
        </Suspense>
      </LegalDocument>
    </div>
  );
}
