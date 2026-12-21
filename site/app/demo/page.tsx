import type { Metadata } from "next";
import { EmbedderDemoBrowser } from "@/components/embedder-demo-browser";
import { backendOrigin } from "@/lib/dashboard";

export const metadata: Metadata = {
  title: "Free-Tier Browser Demo",
  description:
    "Sign in with an embed account to open the metered multi-tab Wormhole browser demo with Google Search, omnibox navigation, and the v2 encrypted tunnel with browser-side HTML/CSS/JS rewriting.",
};

export default function DemoPage() {
  const origin = backendOrigin();
  const devToken = process.env.NODE_ENV === "development" && process.env.WORMHOLE_DEV_BROWSE_TOKEN;
  if (devToken && new URL(origin).hostname === "127.0.0.1") {
    const src = new URL("/frame/", origin);
    src.searchParams.set("token", devToken);
    return (
      <section className="container">
        <h1>Local Wormhole browser</h1>
        <p>
          <a href={src.href} target="_blank" rel="noopener noreferrer">
            Open in browser tab
          </a>
          {" "}to test pages outside the embedded frame.
        </p>
        <iframe
          title="Local Wormhole browser"
          src={src.href}
          sandbox="allow-same-origin allow-scripts allow-forms allow-popups"
          style={{ width: "100%", height: "85vh", border: 0, overscrollBehavior: "contain" }}
        />
      </section>
    );
  }
  return <EmbedderDemoBrowser origin={origin} />;
}
