import { VERSION } from "@/lib/release";

const LICENSE_URL = "https://github.com/InternetBowser670/wormhole/blob/HEAD/LICENSE";

export function SiteFooter() {
  return (
    <footer className="site-footer">
      <div className="footer-bar">
        <p className="footer-primary">
          © 2026 InternetBowser · Wormhole <span className="nums">{VERSION}</span> ·{" "}
          <a href="https://internetbowser.com">internetbowser.com</a>
        </p>
        <p className="footer-license">
          Licensed under{" "}
          <a href={LICENSE_URL}>PolyForm Strict 1.0.0</a>. Noncommercial use is
          allowed. Copies, changes, and forks are not.
        </p>
      </div>
    </footer>
  );
}
