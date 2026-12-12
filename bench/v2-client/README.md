# Browser proxy benchmark

Run from the repository root with the compiled Wormhole server. Set `CHROME_PATH` to a Chromium executable and make `playwright-core` available locally or through `NODE_PATH`. The benchmark uses only loopback and the server's fixture upstream. No browser automation package ships to visitors.

```powershell
$env:SAMPLES = '11'
node bench/v2-client/bench.mjs
$env:RELOAD_ONLY = '1'
node bench/v2-client/bench.mjs
Remove-Item Env:RELOAD_ONLY
node --expose-gc bench/v2-client/memory.mjs
```

For a baseline, pass the saved web directory and matching server binary as positional arguments to `bench.mjs`. Pass only the web directory to `memory.mjs`. Rebuild the runtime with `node scripts/build-runtime.mjs` after changing page sources.

Each sample gets a fresh browser context. The first sample warms the process and is discarded. The page runs with 4× CPU throttling via Chromium's DevTools protocol. The service worker and server have no separate throttle. Cold time covers the initial frame request through the proxied page's load event. Response sizes sum Content-Length for local HTTP responses, including worker dependencies and cache fills. They exclude synthetic responses from the worker, WebSocket traffic, headers and transport framing. Shell JS is a subset of this total.

The fixture contains 3,000 elements and sets 12 cookies. After 100 warm-up iterations, the benchmark times 1,000 distinct relative link assignments, 1,000 plain style writes and 1,000 cookie reads. It checks the resulting DOM and synchronous changes to the document base. It then reloads the page. The separate `RELOAD_ONLY` run measures a reload without that workload.

The memory test uses the real multiplexer with a socket sink. It sends 1,024 distinct 16 KiB buffers, replenishes credit after each write, and measures the change in Node's ArrayBuffer memory after garbage collection while the stream stays open. This isolates retained buffers from browser and server memory.

## Local results on 11 December 2026

Medians of 11 measured runs per version on Windows with Chromium 149.0.7827.55, playwright-core 1.65.2 and Node 26.3.0. The baseline used the web directory at `e9202a8` and the existing server binary. The updated run used the rebuilt server. These are local measurements with simulated CPU slowdown. They exclude internet latency and physical device effects such as thermal throttling.

| Metric | Before | After |
| --- | ---: | ---: |
| Cold automatic navigation | 304.5 ms | 180.1 ms |
| Cold response body bytes | 2,601,705 | 1,326,761 |
| Cold HTTP responses | 47 | 25 |
| Frame shell JavaScript bytes | 406,539 | 49,992 |
| Relative link assignments | 196.9 ms | 35.6 ms |
| Plain style writes | 141.8 ms | 3.8 ms |
| Cookie reads | 10.2 ms | 0.5 ms |
| Plain reload | 50.5 ms | 44.7 ms |
| Reload immediately after DOM workload | 64.4 ms | 98.6 ms |

The post-workload reload regressed by 34.2 ms in this pass. The separate open-stream test measured 16,777,225 additional ArrayBuffer bytes before and 9 after.

## Reload follow-up in 2.2.9

The follow-up reran the original client, a saved copy of the first pass, and the updated client under the same fixture and throttle. Each column is the median of 11 samples. With gzip enabled, response sizes count the encoded HTTP body. The two earlier versions served identity bodies. Set `PAINT=1` to collect first contentful paint after the timed reload.

| Metric | Original | First pass | Follow-up |
| --- | ---: | ---: | ---: |
| Cold automatic navigation | 363.9 ms | 210.3 ms | 176.1 ms |
| Cold response body bytes | 2,601,705 | 1,326,761 | 305,318 |
| Frame shell JavaScript bytes | 406,539 | 49,992 | 7,150 |
| Relative link assignments | 263.2 ms | 43.9 ms | 10.5 ms |
| Reload immediately after DOM work | 75.4 ms | 88.0 ms | 46.2 ms |
| First contentful paint on that reload | 156 ms | 92 ms | 116 ms |
| Plain reload in a separate run | 56.4 ms | 56.6 ms | 61.3 ms |

Chromium traces showed that the first pass could lay out and paint a partially parsed document before the load event. The follow-up preloads the runtime at navigation time and speeds up URL writes. Reload reaches the load event sooner, while first contentful paint takes 24 ms longer than the first pass. A second run in reverse order reproduced the pattern. Reload finished in 47.9 ms after the DOM work versus 97.3 ms in the first pass. First contentful paint took 120 ms versus 100 ms. The separate plain reload run measured a 4.7 ms increase.

## Reload retest in 2.2.11

The benchmark now uses a buffered paint observer, which avoids scheduling a Playwright poll on each animation frame while waiting for paint. These are medians from 13 fresh browser contexts per version with the same Chromium build and 4× slowdown. The test rotated the first pass, this update and a preload experiment within one Chromium process. The experiment did not ship.

| Metric | First pass | 2.2.11 |
| --- | ---: | ---: |
| Plain reload | 60.0 ms | 55.7 ms |
| First contentful paint on a plain reload | 152 ms | 140 ms |
| Reload after DOM work | 91.9 ms | 50.3 ms |
| First contentful paint after DOM work | 92 ms | 124 ms |
| Document-side WASM requests across navigation and reload | 2 | 0 |

The plain reload slowdown did not reproduce with these changes. The post-workload first-paint slowdown still reproduced at 4× CPU throttling. In the trace, parsing could reach the load event before layout and paint completed. The page now avoids fetching and instantiating an unused WASM rewriter. It still uses its own WASM instance after the first dynamic rewrite that needs it.

Separate checks took nine samples per version at each rate. At 1×, post-workload first paint was 44 ms in both versions and reload completed in 23.4 ms, down from 36.8 ms. At 6×, first paint was 164 ms, down from 176 ms, and reload completed in 167.7 ms, down from 176.6 ms. Set `CPU_RATE` to repeat at another rate. The 4× result remains the open regression.
