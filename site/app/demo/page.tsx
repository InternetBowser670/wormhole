import type { Metadata } from "next";
import { EmbedderDemoBrowser } from "@/components/embedder-demo-browser";
import { backendOrigin } from "@/lib/dashboard";

export const metadata: Metadata = {
  title: "Free-Tier Browser Demo",
  description:
    "Sign in with an embed account to try the metered multi-tab Wormhole browser demo with Google Search, omnibox navigation, and live HTML/CSS rewriting.",
};

export default function DemoPage() {
  return <EmbedderDemoBrowser origin={backendOrigin()} />;
}
