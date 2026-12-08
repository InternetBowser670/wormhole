import type { Metadata } from "next";
import { LegalDocument } from "@/components/legal-document";
import { SITE_ORIGIN } from "@/lib/api-error";
import { privacyDocument } from "@/lib/legal";

export const metadata: Metadata = {
  title: "Privacy",
  description: privacyDocument.description,
  alternates: { canonical: `${SITE_ORIGIN}/privacy` },
};

export default function PrivacyPage() {
  return (
    <div className="container">
      <LegalDocument doc={privacyDocument} />
    </div>
  );
}
