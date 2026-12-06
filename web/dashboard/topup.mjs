// ESM wrapper around the exact browser script web/dashboard/topup.js for Node.js tests.
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const source = fs.readFileSync(path.join(__dirname, "topup.js"), "utf8");
const sandbox = {
  window: {},
  crypto: globalThis.crypto,
  fetch: globalThis.fetch,
  TextEncoder: globalThis.TextEncoder,
  TextDecoder: globalThis.TextDecoder,
  btoa: globalThis.btoa,
  atob: globalThis.atob,
};
sandbox.window.crypto = globalThis.crypto;
sandbox.window.fetch = globalThis.fetch;
sandbox.globalThis = sandbox;
vm.runInNewContext(source, sandbox, { filename: "topup.js" });

export const {
  keccak256,
  randomNonceHex,
  encodeBase64Json,
  decodeBase64Json,
  parseChainId,
  buildEip712TypedData,
  computeEip712Digest,
  createDevSigner,
  createBrowserWalletSigner,
  performTopup,
} = sandbox.window.WormholeTopup;
