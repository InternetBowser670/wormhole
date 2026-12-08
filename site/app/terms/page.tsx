import type { Metadata } from "next";
import { LegalDocument } from "@/components/legal-document";
import { SITE_ORIGIN } from "@/lib/api-error";
import { termsDocument } from "@/lib/legal";

export const metadata: Metadata = {
  title: "Terms",
  description: termsDocument.description,
  alternates: { canonical: `${SITE_ORIGIN}/terms` },
};

export default function TermsPage() {
  return (
    <div className="container">
      <LegalDocument doc={termsDocument} />
    </div>
  );
}
