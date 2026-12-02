import { VERSION } from "@/lib/release";

const LICENSE_URL = "https://github.com/InternetBowser670/wormhole/blob/HEAD/LICENSE";

export function SiteFooter() {
  return (
    <footer className="site-footer">
      <div className="footer-bar">
        <p>© 2026 Joshua Ghattas. Wormhole {VERSION}.</p>
        <p>
          The project is under{" "}
          <a href={LICENSE_URL}>PolyForm Strict 1.0.0</a>. Noncommercial use is
          allowed. Copies, changes, and forks are not.
        </p>
      </div>
    </footer>
  );
}
