// Bench-only loader. Makes rewriter-wasm.js report WASM as unavailable so
// production rewriteHtml / rewriteJs take their existing JS fallbacks.
// Production files are not modified and the WASM path is not slowed.

export async function load(url, context, nextLoad) {
  const result = await nextLoad(url, context);
  if (result.format !== "module" || !url.includes("/rewriter-wasm.js")) return result;
  const source = Buffer.from(result.source).toString("utf8");
  const patched = source.replaceAll(
    "if (!wasmReady)",
    "if (globalThis.__WH_FORCE_JS || !wasmReady)",
  );
  if (patched === source) {
    throw new Error("force-js hook did not find wasmReady checks in rewriter-wasm.js");
  }
  return { ...result, source: patched };
}
