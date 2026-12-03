import { backendOrigin } from "../backend.js";
import { proxyCall } from "../url.js";

const token = new URLSearchParams(location.search).get("token") || "demo";
const result = document.querySelector("#result");

document.querySelector("#open-fixture").addEventListener("click", () => {
  const call = proxyCall(backendOrigin, token);
  if (!call.ok) {
    result.textContent = call.reason === "missing-origin"
      ? "Backend origin is not configured."
      : "The fixture is the only target.";
    return;
  }
  location.assign(call.url);
});
