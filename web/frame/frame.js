import { backendOrigin } from "../backend.js";
import { proxyCall } from "../url.js";

const token = new URLSearchParams(location.search).get("token") || "demo";
const result = document.querySelector("#result");

document.querySelector("#open-fixture").addEventListener("click", () => {
  const call = proxyCall(backendOrigin, token);
  if (!call.ok) {
    result.textContent = "No server is configured. This button calls the backend after deploy.";
    return;
  }
  location.assign(call.url);
});
