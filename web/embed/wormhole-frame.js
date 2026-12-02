export function mountFrame(host, sessionUrl, title) {
  const frame = document.createElement("iframe");
  frame.src = sessionUrl;
  frame.title = title;
  host.appendChild(frame);
}
