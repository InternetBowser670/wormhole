import { SITE_ORIGIN } from "@/lib/api-error";

export const CONTACT_EMAIL = "internetbowsergd@gmail.com";
export const OPERATOR_NAME = "InternetBowser";
export const POLICY_UPDATED = "2026-12-19";
export const POLICY_UPDATED_LABEL = "19 December 2026";

export type Inline =
  | string
  | { t: "a"; href: string; label: string }
  | { t: "code"; text: string };

export type Block =
  | { t: "p"; c: Inline[] }
  | { t: "ul"; items: Inline[][] }
  | { t: "ol"; items: Inline[][] };

export type LegalSection = {
  id: string;
  title: string;
  blocks: Block[];
};

export type LegalDoc = {
  path: "/terms" | "/privacy" | "/abuse";
  title: string;
  description: string;
  eyebrow: string;
  lede: string;
  sections: LegalSection[];
};

const p = (...c: Inline[]): Block => ({ t: "p", c });
const ul = (...items: Inline[][]): Block => ({ t: "ul", items });
const ol = (...items: Inline[][]): Block => ({ t: "ol", items });

function absHref(href: string): string {
  if (href.startsWith("http://") || href.startsWith("https://")) return href;
  return `${SITE_ORIGIN}${href}`;
}

function inlineMarkdown(parts: Inline[]): string {
  return parts
    .map((part) => {
      if (typeof part === "string") return part;
      if (part.t === "code") return `\`${part.text}\``;
      return `[${part.label}](${absHref(part.href)})`;
    })
    .join("");
}

export function legalDocumentMarkdown(doc: LegalDoc): string {
  const lines: string[] = [
    `# ${doc.title}`,
    "",
    `> ${doc.lede}`,
    "",
    `Updated ${POLICY_UPDATED_LABEL}. Operator: ${OPERATOR_NAME}.`,
    "",
  ];

  for (const section of doc.sections) {
    lines.push(`## ${section.title}`, "");
    for (const block of section.blocks) {
      if (block.t === "p") {
        lines.push(inlineMarkdown(block.c), "");
      } else {
        block.items.forEach((item, index) => {
          const marker = block.t === "ol" ? `${index + 1}. ` : "- ";
          lines.push(`${marker}${inlineMarkdown(item)}`);
        });
        lines.push("");
      }
    }
  }

  return lines.join("\n");
}

export const termsDocument: LegalDoc = {
  path: "/terms",
  title: "Terms",
  description:
    "Terms for the hosted Wormhole service: who may use it, what a session costs, what use is prohibited, and how InternetBowser stops a session.",
  eyebrow: "Hosted service",
  lede: "These terms cover the hosted Wormhole service operated by InternetBowser. They apply when you sign in, call the API, or open a page through that service.",
  sections: [
    {
      id: "who",
      title: "Who these terms cover",
      blocks: [
        p(
          "InternetBowser, based in Houston, Texas, operates the hosted service at ",
          { t: "a", href: SITE_ORIGIN, label: "wormhole.internetbowser.com" },
          " and ",
          {
            t: "a",
            href: "https://wormhole-api.internetbowser.com",
            label: "wormhole-api.internetbowser.com",
          },
          ".",
        ),
        p(
          "An embedder is the person who signs in with Google or calls the API with an embedder secret. A visitor is a person who opens a page through an embedder's session. Visitors are not Wormhole accounts and do not get a Wormhole password.",
        ),
        p(
          "A copy of the software you run yourself is your service. These terms cover InternetBowser's hosted service. Commercial sites are permitted on the hosted service under these terms. The source code and self-hosting remain under the ",
          {
            t: "a",
            href: "https://polyformproject.org/licenses/strict/1.0.0",
            label: "PolyForm Strict License 1.0.0",
          },
          ".",
        ),
      ],
    },
    {
      id: "service",
      title: "The service",
      blocks: [
        p(
          "Wormhole lets an embedder put an ",
          { t: "code", text: "http" },
          " or ",
          { t: "code", text: "https" },
          " page inside an iframe. The embedder's server creates an end user and mints a short-lived browse session. ",
          { t: "code", text: "<WormholeFrame>" },
          " renders that session. It does not hold the embedder secret.",
        ),
        p(
          "v2 is the default. The visitor's browser speaks TLS to the target through Wormhole's tunnel. Wormhole records the destination and the byte count. v1 is the fallback: the server fetches the page and rewrites HTML and CSS. v1 leaves script source unchanged.",
        ),
        p(
          "The service refuses loopback, link-local, and private addresses. v2 supports in-proxy OAuth and Google sign-in inside the iframe, with optional Hybrid Remote Chromium viewport handoff when enabled on the server or an external-tab fallback when disabled. Target sites can still block embedding or sign-in. The dashboard's Google sign-in is separate.",
        ),
      ],
    },
    {
      id: "accounts",
      title: "Accounts and sessions",
      blocks: [
        p(
          "Dashboard sign-in is Google. InternetBowser stores the Google subject, the email, and the display name when Google sends one. You generate an API secret in the dashboard. The secret is stored as a hash and shown once.",
        ),
        p(
          "You create end users and mint sessions from your own server. A browse token is bound to one embedder and one end user. The default lifetime is one hour, and the longest lifetime is 24 hours.",
        ),
        p(
          "You are responsible for keeping the API secret on your server. A visitor page must not contain it.",
        ),
      ],
    },
    {
      id: "price",
      title: "Price",
      blocks: [
        p(
          "v1 fetches are free. v2 is billed to the embedder. The published price is $12 for 200 GB, then $0.03 per GB. You pay it as a USDC top-up on Base from the dashboard. A settled top-up adds bytes to the embedder balance. A top-up that fails to settle adds nothing.",
        ),
        p(
          "The Operator Trial is once per account: 10 minutes or 40 MB, whichever comes first. It is there so you can judge speed. It is not capacity for your visitors.",
        ),
        p(
          "The meter counts request bytes plus response bytes. On v2 those are ciphertext bytes. When the end user's remaining bytes are 0, the next fetch is refused. When the embedder balance is 0, unlimited is off, and no trial is active, the next fetch is refused. A fetch already in flight can finish.",
        ),
      ],
    },
    {
      id: "use",
      title: "Acceptable use",
      blocks: [
        p("You will not use the hosted service, or let a visitor use your session, to:"),
        ul(
          ["Break the law, including by distributing child sexual abuse material."],
          ["Phish, defraud, or deliver malware."],
          ["Attack, scan, or overload a system, or probe a private network."],
          ["Infringe copyright after the rightsholder has identified the work and the Wormhole URL."],
          ["Hide the API secret in a page you give to visitors."],
        ),
        p(
          "InternetBowser may refuse a session, or stop one, when a report or the ledger shows this kind of use. The steps are on the ",
          { t: "a", href: "/abuse", label: "Report abuse" },
          " page.",
        ),
      ],
    },
    {
      id: "visitors",
      title: "Your visitors and target sites",
      blocks: [
        p(
          "You decide which pages your visitors open. You are responsible for their use of your sessions. A target site's own terms still apply to that site. Proxying a site can violate that site's terms even when Wormhole completes the request.",
        ),
        p(
          "On a custom domain, follow the dashboard warning for path rewrites: scripts in the proxied page can see a non-HttpOnly cookie, ",
          { t: "code", text: "localStorage" },
          ", and same-origin APIs on that host unless the iframe is sandboxed.",
        ),
      ],
    },
    {
      id: "stop",
      title: "Stopping the service",
      blocks: [
        p(
          "You may stop using the service at any time. InternetBowser may suspend an embedder, zero a balance, or refuse new sessions to protect the service, to enforce these terms, or to honor a lawful request. Bytes already credited stay credited unless a payment settlement fails and is rolled back.",
        ),
        p(
          "The hosted service runs as one process. There is no uptime promise. Maintenance, a full disk, a drained process, or an upstream block can interrupt a session.",
        ),
      ],
    },
    {
      id: "liability",
      title: "Disclaimers and liability",
      blocks: [
        p(
          "The hosted service is provided as available. InternetBowser does not warrant that a target site will render, that a login inside a proxied page will work, or that a visitor's network will allow the iframe.",
        ),
        p(
          "InternetBowser's liability for a claim about the hosted service is limited to the amount you paid for v2 top-ups in the three months before the claim, or $100 if you paid nothing. InternetBowser is not liable for indirect or consequential loss, or for what a visitor does with a session.",
        ),
        p(
          "You will cover claims against InternetBowser that come from your visitors, the pages you proxy, or your use of the API secret.",
        ),
        p(
          "These terms are InternetBowser's rules for the hosted service. They are not legal advice. Texas law governs them, without its conflict-of-law rules. Venue is the state courts in Harris County, Texas, or the federal courts that sit there.",
        ),
      ],
    },
    {
      id: "changes",
      title: "Changes and contact",
      blocks: [
        p(
          "InternetBowser posts changes on this page and updates the date. A price change applies to a top-up started after the change. A top-up that has already settled keeps the bytes it credited.",
        ),
        p(
          "Questions about these terms, and privacy requests, go to ",
          { t: "a", href: `mailto:${CONTACT_EMAIL}`, label: CONTACT_EMAIL },
          " or through ",
          { t: "a", href: "/abuse", label: "Report abuse" },
          ". The privacy policy is at ",
          { t: "a", href: "/privacy", label: "Privacy" },
          ".",
        ),
      ],
    },
  ],
};

export const privacyDocument: LegalDoc = {
  path: "/privacy",
  title: "Privacy",
  description:
    "What InternetBowser stores about embedders, end users, and visitors on the hosted Wormhole service, and how to ask for a copy or deletion.",
  eyebrow: "Hosted service",
  lede: "This policy describes the hosted Wormhole service operated by InternetBowser. It says what that service stores, what a v2 tunnel can see, and how to reach us.",
  sections: [
    {
      id: "scope",
      title: "Who this policy covers",
      blocks: [
        p(
          "This policy covers ",
          { t: "a", href: SITE_ORIGIN, label: "wormhole.internetbowser.com" },
          " and ",
          {
            t: "a",
            href: "https://wormhole-api.internetbowser.com",
            label: "wormhole-api.internetbowser.com",
          },
          ". If you run your own copy, you are the operator of that copy and this policy does not describe your ledger.",
        ),
        p(
          "Embedders sign in with Google. Visitors are not Wormhole accounts. An end user is a row the embedder creates so a visitor can have a budget and a session.",
        ),
      ],
    },
    {
      id: "embedders",
      title: "Embedder accounts",
      blocks: [
        p("When you sign in or use the dashboard, the ledger can store:"),
        ul(
          ["Your Google subject, email, and display name when Google sends one."],
          ["A hash of the API secret, and a 12-character prefix of that secret. The secret itself is shown once and is not stored."],
          ["Balance, usage, unlimited and admin flags, and Operator Trial fields."],
          ["Custom-domain settings and the domain verification token."],
          ["A hashed dashboard session, a CSRF token, and the session expiry."],
          ["For a USDC top-up: the payer address, network, amount, nonce, credited bytes, status, and transaction hash."],
        ),
      ],
    },
    {
      id: "visitors",
      title: "End users and visitors",
      blocks: [
        p("For an end user, the ledger stores the id, the embedder id, remaining bytes, and consumed bytes."),
        p(
          "A browse session stores a hash of the token, the embedder, the end user, and the expiry. The token in the iframe URL is the credential for that session. Anyone who has the token can use it until it expires.",
        ),
        p(
          "On v1, cookies for a target site are stored on the server, keyed by end user and target host. They are sent to that target. They are not written into the visitor's browser as the target's cookies.",
        ),
        p(
          "On v2, target cookies stay in the visitor's browser. Wormhole does not receive those cookies, the target headers, or the target body.",
        ),
      ],
    },
    {
      id: "tunnel",
      title: "What a request exposes",
      blocks: [
        p(
          "Visitor TLS to Wormhole ends at the reverse proxy in front of the process. The process sees the direct peer address. When that peer is a trusted proxy, it uses the client address from the forwarded headers.",
        ),
        p(
          "On v1, the target URL can appear in the path, and the server fetches and reads HTML and CSS so it can rewrite them.",
        ),
        p(
          "On v2, Wormhole sees the destination host and port and the number of bytes in each direction. The visitor's browser terminates TLS to the target. Wormhole carries ciphertext.",
        ),
        p(
          "The visitor's browser caches Wormhole's engine files for the service-worker version. Pages from the target site are not stored in that cache.",
        ),
      ],
    },
    {
      id: "payments",
      title: "Payments and Google",
      blocks: [
        p(
          "Google is the identity provider for embedder sign-in. Google's own policy covers that sign-in.",
        ),
        p(
          "A v2 top-up is a USDC transfer on Base. The payer address and the transfer are public on that chain. The hosted service sends the payment payload to the configured facilitator to verify it and settle it. The production facilitator is PayAI.",
        ),
      ],
    },
    {
      id: "use",
      title: "How it is used",
      blocks: [
        p("InternetBowser uses this information to:"),
        ul(
          ["Run sign-in, sessions, metering, custom domains, and top-ups."],
          ["Refuse private-network targets and enforce a zero balance."],
          ["Review an abuse or privacy report and stop the session it identifies."],
          ["Answer a lawful request."],
        ),
        p(
          "InternetBowser does not sell this information and does not use it for advertising.",
        ),
      ],
    },
    {
      id: "reports",
      title: "Reports you send",
      blocks: [
        p(
          "An abuse or privacy report contains what you type into the form and send by email: a reason, a description, any URLs, a time, and your name and email if you include them. InternetBowser uses it to investigate, to stop a session, and to reply when you left an email.",
        ),
        p(
          "The form on ",
          { t: "a", href: "/abuse", label: "Report abuse" },
          " prepares the message in your browser session and asks your mail app to send it. The report is filed when ",
          { t: "a", href: `mailto:${CONTACT_EMAIL}`, label: CONTACT_EMAIL },
          " receives it.",
        ),
        p(
          "When you send product feedback through the website, API, or MCP, InternetBowser stores the category, title, description, submission time, source, and email if provided. Saved admins use those details to review the feedback and follow up. The service uses a separate, temporary record derived from your IP address to limit repeat submissions.",
        ),
      ],
    },
    {
      id: "retention",
      title: "How long it is kept",
      blocks: [
        p(
          "Account, ledger, and cookie-jar rows stay while the account is in use and while InternetBowser needs them to operate, bill, resolve a dispute, or document an abuse action. Browse sessions expire on their own. The default is one hour and the maximum is 24 hours.",
        ),
        p(
          "You may ask us to delete an embedder account. We delete or detach what we can. We keep a record we still need for a legal duty or for an abuse case.",
        ),
        p(
          "Request logs follow the host's log settings. A log line can include the request path. On v1 that path can include the target URL.",
        ),
      ],
    },
    {
      id: "requests",
      title: "Your requests, children, and where it runs",
      blocks: [
        p(
          "Email ",
          { t: "a", href: `mailto:${CONTACT_EMAIL}`, label: CONTACT_EMAIL },
          " to ask for a copy, a correction, or deletion. You can also choose Privacy request on ",
          { t: "a", href: "/abuse", label: "Report abuse" },
          ". Include the Google email on the embedder account so we can find the row.",
        ),
        p(
          "The hosted service is not directed at children under 13, and InternetBowser does not knowingly keep a child's personal information as an embedder account.",
        ),
        p(
          "The operator is in Houston, Texas. The hosted API process runs in the United States.",
        ),
        p(
          "Changes are posted on this page with a new date. The rules for using the service are on ",
          { t: "a", href: "/terms", label: "Terms" },
          ".",
        ),
      ],
    },
  ],
};

export const abuseDocument: LegalDoc = {
  path: "/abuse",
  title: "Report abuse",
  description:
    "How to report illegal or harmful use of hosted Wormhole, what InternetBowser does with the report, and how a session is stopped.",
  eyebrow: "Hosted service",
  lede: "Use this page to report illegal or harmful use of InternetBowser's hosted Wormhole service, or to make a privacy request. Filing the report means emailing it. The form below prepares that email.",
  sections: [
    {
      id: "what",
      title: "What to report",
      blocks: [
        p("Report a hosted Wormhole session that is being used for:"),
        ul(
          ["Child sexual abuse material."],
          ["Phishing, fraud, or malware."],
          ["An attack, a scan, or an attempt to reach a private network."],
          ["Copyright infringement, if you can identify the work and the Wormhole URL."],
          ["Any other use that breaks the ", { t: "a", href: "/terms", label: "Terms" }, "."],
        ),
        p(
          "A privacy request, or an appeal of a session that was stopped, uses the same form. Pick that reason so the report is sorted correctly.",
        ),
      ],
    },
    {
      id: "omit",
      title: "What to leave out",
      blocks: [
        p(
          "Do not attach or paste illegal images, exploit code, or a copy of the copyrighted work. Send the Wormhole URL, the target URL if you know it, the time, and a short description.",
        ),
        p(
          "For child sexual abuse material, also file a report with the ",
          {
            t: "a",
            href: "https://report.cybertip.org/",
            label: "National Center for Missing & Exploited Children",
          },
          ". Send InternetBowser the URL so the session can be cut off. Do not send the imagery.",
        ),
      ],
    },
    {
      id: "file",
      title: "How a report is filed",
      blocks: [
        p(
          "Fill in the form and choose Prepare the email. Your mail app then sends the message to ",
          { t: "a", href: `mailto:${CONTACT_EMAIL}`, label: CONTACT_EMAIL },
          ". The report is filed when that mailbox receives it.",
        ),
        p(
          "You may email that address directly. Include the same facts the form asks for. An email is optional on a child-safety report if you do not want a reply. Privacy requests and appeals need an email so we can answer.",
        ),
      ],
    },
    {
      id: "after",
      title: "What happens after it arrives",
      blocks: [
        p(
          "InternetBowser reads child-safety reports, reports of ongoing harm, and active attacks first. Other reports are read in the order they arrive.",
        ),
        p(
          "We match the URL, host, token, or custom domain to an embedder in the ledger. On v2 we can see the destination host and the byte count. We cannot read the page, the cookies, or the body. On v1 the server has already fetched the document to rewrite HTML and CSS.",
        ),
        ol(
          ["If the embedder is a saved admin, revoke admin. Admin accounts are exempt from byte limits, so a zero balance does not stop them."],
          ["If unlimited embed is on, revoke it. Unlimited skips the embedder balance check."],
          ["Set that embedder's balance to 0."],
          ["Set the reported end user's remaining bytes to 0. If the end user is not clear, set remaining bytes to 0 for that embedder's end users."],
        ),
        p(
          "The next fetch returns HTTP 403. An open v2 tunnel closes with WebSocket close code 1008 when the budget is exhausted. A fetch already in flight can finish. Free-demo sessions for that embedder are revoked when the embedder logs out, and a zero budget stops them on the next request.",
        ),
        p(
          "When the report includes an email, we reply with the report id and what was stopped.",
        ),
      ],
    },
    {
      id: "appeal",
      title: "Appeals and copyright",
      blocks: [
        p(
          "An embedder appeals by sending Appeal a suspension with the report id. Bytes are restored only when the report was wrong or the use has stopped.",
        ),
        p(
          "A copyright report should name the work, the Wormhole URL, and how to reach you. We stop the session. This mailbox is not a registered DMCA agent.",
        ),
      ],
    },
  ],
};
