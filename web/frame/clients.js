import { WormholeCookieJar } from "../cookie-jar.js";
import { WormholeHttpClient } from "../http-client.js";
import { attachTunnelBridge, WormholeTransport } from "../tunnel.js";
import { connectWebSocket, WormholeWebSocket } from "../ws-client.js";

// Only a persistent, interactive frame needs its own client and tunnel bridge.
export function createFrameClients(win, { proxyBase, token, encodeTarget, transportMode, trustedCerts, rejectUnauthorized }) {
  const transport = new WormholeTransport({
    proxyBase,
    token,
    encodeTarget,
    mode: transportMode,
  });
  const cookieJar = new WormholeCookieJar();
  const httpClient = new WormholeHttpClient({
    transport,
    cookieJar,
    trustedCerts,
    rejectUnauthorized,
    keepAlive: true,
  });

  if (win) {
    win.wormholeTransport = transport;
    win.wormholeCookieJar = cookieJar;
    win.wormholeHttpClient = httpClient;
    win.WormholeWebSocket = WormholeWebSocket;
    win.wormholeConnectWebSocket = (targetUrl, protocols, wsOpts = {}) =>
      connectWebSocket(targetUrl, protocols, {
        transport,
        cookieJar,
        trustedCerts,
        rejectUnauthorized,
        ...wsOpts,
      });
    const detachBridge = attachTunnelBridge(win, transport);
    if (typeof win.addEventListener === "function") {
      win.addEventListener("pagehide", () => {
        detachBridge();
        httpClient.close().catch(() => {});
        transport.closeAll(1000, "pagehide");
      });
    }
  }
  return { transport, cookieJar, httpClient };
}
