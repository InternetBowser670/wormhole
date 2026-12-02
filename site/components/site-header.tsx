"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ThemeToggle } from "@/components/theme-toggle";
import { VERSION } from "@/lib/release";

const links = [
  { href: "/#demo", label: "Demo", path: "" },
  { href: "/dashboard", label: "Embedder", path: "/dashboard" },
  { href: "/admin", label: "Admin", path: "/admin" },
  { href: "/changelog", label: "Changelog", path: "/changelog" },
] as const;

export function SiteHeader() {
  const pathname = usePathname();

  return (
    <header className="site-header">
      <div className="header-bar">
        <Link className="brand" href="/">
          <img src="/icon.svg" width="32" height="32" alt="" />
          Wormhole
        </Link>
        <nav className="header-nav" aria-label="Primary">
          {links.map((link) => {
            const current = link.path !== "" && pathname === link.path;
            return (
              <Link
                key={link.href}
                href={link.href}
                aria-current={current ? "page" : undefined}
              >
                {link.label}
              </Link>
            );
          })}
          <Link
            className="version"
            href="/changelog"
            aria-current={pathname === "/changelog" ? "page" : undefined}
          >
            {VERSION}
          </Link>
          <ThemeToggle />
        </nav>
      </div>
    </header>
  );
}
