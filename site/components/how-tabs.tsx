const steps = [
  {
    title: "Embed",
    lead: "Your backend mints a short-lived session.",
    body: "<WormholeFrame> renders an isolated iframe on Wormhole’s origin, or on your verified domain. The browser never holds an API secret.",
  },
  {
    title: "Tunnel",
    lead: "The visitor’s browser speaks TLS itself.",
    body: "Traffic goes through /t/<token>/… and Wormhole’s SSRF-guarded relay. Wormhole carries ciphertext, and counts the bytes.",
  },
  {
    title: "Rewrite",
    lead: "The page is rebuilt inside the frame.",
    body: "A Service Worker rewrites HTML, CSS, URLs, and JavaScript. If that worker is unavailable, the server-side v1 route (/p/*) is the fallback.",
  },
] as const;

export function HowTabs() {
  return (
    <section className="section" aria-labelledby="how-title">
      <div className="home-intro home-reveal">
        <p className="eyebrow">Session</p>
        <h2 id="how-title">How a session works</h2>
        <p>Embed. Then the tunnel. Then the rewrite.</p>
      </div>
      <ol className="how-steps">
        {steps.map((step, index) => (
          <li key={step.title} className="how-step">
            <span className="how-index" aria-hidden="true">
              {index + 1}
            </span>
            <h3>{step.title}</h3>
            <p className="how-lead">{step.lead}</p>
            <p>{step.body}</p>
          </li>
        ))}
      </ol>
    </section>
  );
}
