const highlights = [
  {
    title: "Encrypted tunnel",
    body: "The browser opens TLS through /t/<token>/…. Wormhole relays the bytes. It does not read headers, cookies, or bodies.",
  },
  {
    title: "Browser rewrite",
    body: "A Service Worker rewrites the page inside the frame. Modules, fetch, WebSockets, and cookies stay there.",
  },
  {
    title: "Byte meter",
    body: "Request size and response size debit the user and the embedder together. At zero, the next fetch stops.",
  },
  {
    title: "Your domain",
    body: "Serve the frame from a verified host. Dashboard, admin, and OAuth stay on Wormhole’s origin.",
  },
] as const;

export function HomeHighlights() {
  return (
    <section className="section" aria-labelledby="highlights-title">
      <div className="home-intro home-reveal">
        <p className="eyebrow">The proxy</p>
        <h2 id="highlights-title">Four jobs, kept apart.</h2>
        <p>Each card is one job.</p>
      </div>
      <ul className="highlight-grid">
        {highlights.map((item, index) => (
          <li key={item.title} className="highlight">
            <span className="highlight-index" aria-hidden="true">
              {String(index + 1).padStart(2, "0")}
            </span>
            <h3>{item.title}</h3>
            <p>{item.body}</p>
          </li>
        ))}
      </ul>
    </section>
  );
}
