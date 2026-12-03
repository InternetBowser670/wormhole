import type { Metadata } from "next";
import { EmbedderDashboard } from "@/components/embedder-dashboard";
import { backendOrigin } from "@/lib/dashboard";

export const metadata: Metadata = {
  title: "Embedder dashboard",
  description:
    "Embedders sign in with Google to manage their API secret, view their end users, and check their balance. Visitors do not get a password.",
};

export default function DashboardPage() {
  return <EmbedderDashboard origin={backendOrigin()} />;
}
