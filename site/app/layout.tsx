import type { Metadata, Viewport } from "next";
import { SiteFooter } from "@/components/site-footer";
import { SiteHeader } from "@/components/site-header";
import { SITE_ORIGIN } from "@/lib/api-error";
import { HOMEPAGE_KEYWORDS } from "@/lib/structured-data";
import "./globals.css";

const themeBoot = `try{var m=document.querySelector('meta[name="color-scheme"]');var s=localStorage.getItem("color-scheme");if(s==="light"||s==="dark"){if(m)m.setAttribute("content",s);document.documentElement.dataset.theme=s;}}catch(e){}`;

export const metadata: Metadata = {
  metadataBase: new URL(SITE_ORIGIN),
  title: {
    default: "Wormhole: Hosted Web Proxy & Iframe API",
    template: "%s · Wormhole",
  },
  description:
    "Wormhole is a hosted C++20 web proxy and iframe embedding API. An embedder adds <WormholeFrame>, and a visitor opens an http or https page inside an isolated iframe on Wormhole’s origin.",
  keywords: [...HOMEPAGE_KEYWORDS],
  icons: { icon: "/icon.svg" },
  openGraph: {
    type: "website",
    siteName: "Wormhole",
    title: "Wormhole: Hosted Web Proxy & Iframe API",
    description:
      "Hosted C++20 web proxy and iframe embedding API with a v2 encrypted byte tunnel, browser-side TLS and HTML/CSS/JS rewriting, SSRF guard, per-user cookie jar, and byte metering.",
    url: SITE_ORIGIN,
  },
  twitter: {
    card: "summary",
    title: "Wormhole: Hosted Web Proxy & Iframe API",
    description:
      "Hosted C++20 web proxy and iframe embedding API with a v2 encrypted byte tunnel, browser-side HTML/CSS/JS rewriting, SSRF guard, and React <WormholeFrame>.",
  },
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  colorScheme: "dark light",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" suppressHydrationWarning data-scroll-behavior="smooth">
      <body>
        <script dangerouslySetInnerHTML={{ __html: themeBoot }} />
        <a className="skip" href="#content">
          Skip to content
        </a>
        <SiteHeader />
        <main id="content" className="page">
          {children}
        </main>
        <SiteFooter />
      </body>
    </html>
  );
}
