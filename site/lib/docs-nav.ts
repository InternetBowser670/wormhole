import { VERSION } from "@/lib/release";

export type DocNavItem = {
  slug: string;
  href: string;
  title: string;
  shortTitle?: string;
  badge?: string;
};

export type DocNavSection = {
  id: string;
  title: string;
  items: DocNavItem[];
};

export const DOCS_NAV: readonly DocNavSection[] = [
  {
    id: "getting-started",
    title: "Getting Started",
    items: [
      {
        slug: "index",
        href: "/docs",
        title: "Wormhole API Documentation & v2 Overview",
        shortTitle: "Overview",
        badge: `v${VERSION}`,
      },
      {
        slug: "agent-prompts",
        href: "/docs/agent-prompts",
        title: "AI Agent Setup & Prompts",
        shortTitle: "AI Agent Setup",
        badge: "Fastest",
      },
      {
        slug: "quickstart",
        href: "/docs/quickstart",
        title: "Manual Setup Guide",
        shortTitle: "Manual Setup",
      },
    ],
  },
  {
    id: "integration",
    title: "Integration & Code",
    items: [
      {
        slug: "examples",
        href: "/docs/examples",
        title: "Code Examples",
        shortTitle: "Code Examples",
      },
      {
        slug: "react-embed",
        href: "/docs/react-embed",
        title: "<WormholeFrame> & Iframe Shell",
        shortTitle: "React & Iframe Shell",
      },
      {
        slug: "static-sites",
        href: "/docs/static-sites",
        title: "Static Sites & Serverless Backends",
        shortTitle: "Static Sites",
      },
      {
        slug: "custom-domains",
        href: "/docs/custom-domains",
        title: "Custom-Domain Serving",
        shortTitle: "Custom Domains",
        badge: "New",
      },
    ],
  },
  {
    id: "reference",
    title: "Reference & Operations",
    items: [
      {
        slug: "api",
        href: "/docs/api",
        title: "Wormhole HTTP API Reference",
        shortTitle: "API Reference",
      },
      {
        slug: "feedback",
        href: "/docs/feedback",
        title: "Feedback API, MCP & Triage",
        shortTitle: "Feedback",
      },
      {
        slug: "concepts",
        href: "/docs/concepts",
        title: "Metering, Cookies & Security",
        shortTitle: "Metering & Security",
      },
      {
        slug: "self-hosting",
        href: "/docs/self-hosting",
        title: "Self-Hosting & Deployment",
        shortTitle: "Self-Hosting",
      },
      {
        slug: "wsl",
        href: "/docs/wsl",
        title: "Local Development on Windows (WSL)",
        shortTitle: "Windows (WSL)",
      },
      {
        slug: "roadmap",
        href: "/docs/roadmap",
        title: "Limitations & Roadmap",
        shortTitle: "Roadmap",
      },
    ],
  },
];

export const DOC_SLUGS: readonly string[] = DOCS_NAV.flatMap((section) =>
  section.items.map((item) => item.slug).filter((slug) => slug !== "index"),
);
