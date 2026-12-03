import type { Metadata } from "next";
import { AdminDashboard } from "@/components/admin-dashboard";
import { backendOrigin, canAccessAdminDashboard } from "@/lib/dashboard";

export const metadata: Metadata = {
  title: "Admin dashboard",
  description:
    "Restricted to saved admins listed in the Wormhole SQLite admins table.",
  robots: { index: false, follow: false },
};

export default function AdminPage() {
  return (
    <AdminDashboard
      origin={backendOrigin()}
      previewEnabled={canAccessAdminDashboard()}
    />
  );
}
