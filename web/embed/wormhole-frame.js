export function mountFrame(host, sessionUrl, title) {
  const frame = document.createElement("iframe");
  frame.src = sessionUrl;
  frame.title = title;
  frame.width = "100%";
  frame.height = "600";
  host.appendChild(frame);
}
