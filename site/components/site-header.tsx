"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Suspense } from "react";
import { ThemeToggle } from "@/components/theme-toggle";
import { VERSION } from "@/lib/release";

const links = [
  { href: "/docs", label: "Docs", path: "/docs" },
  { href: "/demo", label: "Demo", path: "/demo" },
  { href: "/dashboard", label: "Dashboard", path: "/dashboard" },
  { href: "/status", label: "Status", path: "/status" },
  { href: "/changelog", label: "Changelog", path: "/changelog" },
] as const;

function StaticNavLinks() {
  return (
    <div className="nav-links">
      {links.map((link) => (
        <Link key={link.href} href={link.href} className="nav-link">
          {link.label}
        </Link>
      ))}
    </div>
  );
}

function ActiveNavLinks() {
  const pathname = usePathname();

  return (
    <div className="nav-links">
      {links.map((link) => {
        const current =
          pathname === link.path ||
          (link.path === "/docs" && pathname.startsWith("/docs/"));
        return (
          <Link
            key={link.href}
            href={link.href}
            className="nav-link"
            aria-current={current ? "page" : undefined}
          >
            {link.label}
          </Link>
        );
      })}
    </div>
  );
}

export function SiteHeader() {
  return (
    <header className="site-header">
      <div className="header-bar">
        <div className="brand-group">
          <Link className="brand" href="/">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/icon.svg" width="30" height="30" alt="" />
            <span>Wormhole</span>
          </Link>
          <Link
            className="version-badge"
            href="/changelog"
            aria-label={`Version ${VERSION}, view changelog`}
          >
            {VERSION}
          </Link>
        </div>
        <nav className="header-nav" aria-label="Primary">
          <Suspense fallback={<StaticNavLinks />}>
            <ActiveNavLinks />
          </Suspense>
          <ThemeToggle />
        </nav>
      </div>
    </header>
  );
}
