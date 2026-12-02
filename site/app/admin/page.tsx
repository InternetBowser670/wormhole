import type { Metadata } from "next";
import { AdminDashboard } from "@/components/admin-dashboard";
import { backendOrigin } from "@/lib/dashboard";

export const metadata: Metadata = {
  title: "Admin dashboard",
  description:
    "A saved admin sees the admin list, embedder accounts, and end users, and can grant admin, grant unlimited embed, and set remaining bytes.",
};

export default function AdminPage() {
  return <AdminDashboard origin={backendOrigin()} />;
}
