import type { Metadata, Viewport } from "next";
import { SiteFooter } from "@/components/site-footer";
import { SiteHeader } from "@/components/site-header";
import "./globals.css";

const themeBoot = `try{var m=document.querySelector('meta[name="color-scheme"]');var s=localStorage.getItem("color-scheme");if(m&&(s==="light"||s==="dark"))m.setAttribute("content",s)}catch(e){}`;

export const metadata: Metadata = {
  title: {
    default: "Wormhole",
    template: "%s · Wormhole",
  },
  description:
    "Wormhole is a hosted web proxy. An embedder adds a React component, and a visitor opens an http or https page inside an iframe on Wormhole’s origin.",
  icons: { icon: "/icon.svg" },
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  colorScheme: "light dark",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en">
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
