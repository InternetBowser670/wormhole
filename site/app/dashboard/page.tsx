import type { Metadata } from "next";
import { EmbedderDashboard } from "@/components/embedder-dashboard";
import { backendOrigin } from "@/lib/dashboard";

export const metadata: Metadata = {
  title: "Embedder dashboard",
  description:
    "Embedders sign in with Google. The page shows the stored email, name, and subject. Visitors do not get a password.",
};

export default function DashboardPage() {
  return <EmbedderDashboard origin={backendOrigin()} />;
}
