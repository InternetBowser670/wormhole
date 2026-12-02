import { backendOrigin } from "../backend.js";
import { proxyCall } from "../url.js";

const token = new URLSearchParams(location.search).get("token") || "demo";
const result = document.querySelector("#result");
const soon = document.querySelector("#soon");
soon.hidden = Boolean(backendOrigin);

document.querySelector("#open-fixture").addEventListener("click", () => {
  const call = proxyCall(backendOrigin, token);
  if (!call.ok) {
    result.textContent = call.reason === "not-deployed"
      ? "Coming soon. This page does not call a server yet."
      : "The fixture is the only target.";
    return;
  }
  location.assign(call.url);
});
