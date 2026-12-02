import Link from "next/link";
import { ThemeToggle } from "@/components/theme-toggle";
import { VERSION } from "@/lib/release";

export function SiteHeader() {
  return (
    <header className="site-header">
      <div className="header-bar">
        <Link className="brand" href="/">
          <img src="/icon.svg" width="32" height="32" alt="" />
          Wormhole
        </Link>
        <nav className="header-nav" aria-label="Primary">
          <Link href="/#demo">Demo</Link>
          <Link href="/changelog">Changelog</Link>
          <Link className="version" href="/changelog">
            {VERSION}
          </Link>
          <ThemeToggle />
        </nav>
      </div>
    </header>
  );
}
