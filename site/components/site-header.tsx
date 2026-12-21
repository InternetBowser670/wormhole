"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Suspense } from "react";
import { ThemeToggle } from "@/components/theme-toggle";
import { VERSION } from "@/lib/release";

const links = [
  { href: "/docs", label: "Docs" },
  { href: "/dashboard", label: "Dashboard" },
  { href: "/status", label: "Status" },
  { href: "/changelog", label: "Changelog" },
];

function HeaderBar({ pathname }: { pathname?: string }) {
  const navigation = links.map(({ href, label }) => (
    <Link
      key={href}
      href={href}
      aria-current={
        pathname === href || pathname?.startsWith(href + "/") ? "page" : undefined
      }
    >
      {label}
    </Link>
  ));

  return (
    <div className="header-bar">
      <Link className="brand" href="/">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/icon.svg" width="26" height="26" alt="" />
        Wormhole
      </Link>
      <Link className="site-version" href="/changelog" aria-label={`Version ${VERSION}, view changelog`}>
        v{VERSION}
      </Link>
      <nav className="site-links" aria-label="Primary navigation">
        {navigation}
      </nav>
      <ThemeToggle />
      <Link className="site-demo" href="/demo" aria-current={pathname === "/demo" ? "page" : undefined}>
        Open demo
        <svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true">
          <path d="M3 13 13 3M4 3h9v9" fill="none" stroke="currentColor" strokeWidth="1.6" />
        </svg>
      </Link>
      <button className="site-menu" type="button" aria-label="Menu" popoverTarget="mobile-nav">
        <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true">
          <path d="M1 7h18M1 13h18" fill="none" stroke="currentColor" strokeWidth="1.5" />
        </svg>
      </button>
      <nav
        id="mobile-nav"
        popover="auto"
        aria-label="Mobile navigation"
        onClick={(event) => event.currentTarget.hidePopover()}
      >
        {navigation}
      </nav>
    </div>
  );
}

function CurrentHeader() {
  return <HeaderBar pathname={usePathname()} />;
}

export function SiteHeader() {
  return (
    <header className="site-header">
      <Suspense fallback={<HeaderBar />}>
        <CurrentHeader />
      </Suspense>
    </header>
  );
}
