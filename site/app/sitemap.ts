import type { MetadataRoute } from "next";
import { SITE_ORIGIN } from "@/lib/api-error";
import { DOCS_NAV } from "@/lib/docs";

export default function sitemap(): MetadataRoute.Sitemap {
  const staticPaths = [
    "/",
    "/docs",
    "/cli",
    "/sdk",
    "/demo",
    "/dashboard",
    "/status",
    "/changelog",
    "/terms",
    "/privacy",
    "/abuse",
    "/feedback",
    "/agent-instructions.md",
  ];
  const docPaths = DOCS_NAV.flatMap((section) =>
    section.items.map((item) => item.href),
  );

  const uniquePaths = Array.from(new Set([...staticPaths, ...docPaths]));

  return uniquePaths.map((pathname) => ({
    url: `${SITE_ORIGIN}${pathname}`,
    changeFrequency: pathname === "/status" ? "hourly" : "weekly",
    priority: pathname === "/" ? 1 : pathname.startsWith("/docs") ? 0.8 : 0.7,
  }));
}
