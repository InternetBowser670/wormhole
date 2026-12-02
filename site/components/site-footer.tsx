import { VERSION } from "@/lib/release";

const LICENSE_URL = "https://github.com/InternetBowser670/wormhole/blob/HEAD/LICENSE";

export function SiteFooter() {
  return (
    <footer className="site-footer">
      <div className="footer-bar">
        <p>
          © 2026 InternetBowser. Wormhole {VERSION}.{" "}
          <a href="https://internetbowser.com">https://internetbowser.com</a>
        </p>
        <p>
          The project is under{" "}
          <a href={LICENSE_URL}>PolyForm Strict 1.0.0</a>. Noncommercial use is
          allowed. Copies, changes, and forks are not.
        </p>
      </div>
    </footer>
  );
}
