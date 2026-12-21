# Anti-Slop Audit 001 Follow-Up (2026-12-20)

Applied approved changes (`all`) from [audit-001-2026-12-20.md](audit-001-2026-12-20.md) and bumped the single-source changelog version to `2.3.8` in `site/lib/release.ts` per `AGENTS.md`.

## Summary of Fixes Applied

### Accessibility, Focus, Semantics & Keyboard (#1-#19)
- Added `:focus-within` outline to `.docs-search-input-row` (`site/app/docs/docs.css`).
- Added `aria-label`, `aria-controls`, `aria-activedescendant`, Tab/Shift+Tab focus trap, and trigger-focus restore to the docs search modal (`site/components/docs/docs-shell.tsx`).
- Extended global `:focus-visible` (and `forced-colors`) to include `select`, `textarea`, and `summary` (`site/app/globals.css`, `web/dashboard/dashboard.css`).
- Replaced invalid `role="tablist"` wrapping close buttons in `site/components/embedder-demo-browser.tsx` with `aria-pressed` tab buttons plus ArrowLeft/Right/Home/End keyboard navigation.
- Added `aria-pressed` to top-up plan and custom-domain mode button groups (`site/components/embedder-dashboard.tsx`).
- Changed `site/components/theme-toggle.tsx` to use a stable `aria-label="Dark theme"` with `aria-pressed={isDark}` and required `Alt+Shift+D` instead of bare `d`.
- Changed bare `/` docs search shortcut in `site/components/docs/docs-shell.tsx` to `Alt+Shift+/` (keeping `Ctrl/Cmd+K`).
- Replaced nested `<main>` in dev `site/app/demo/page.tsx` with `<section className="container">`.
- Removed `role="img"` from HTML `<figure>` diagrams in `site/lib/docs.ts` so screen readers can access internal diagram text and `<code>`.
- Updated `showGoogle()` in `web/frame/frame.js` to hide `sessionSection` when revealing `#google-accounts` so only one `<h1>` is visible.
- Added `role="img" aria-label="Remote browser viewport"` to `#remote-canvas`, `role="status" aria-live="polite"` to `#remote-status`, and a visible label to `#target-url` (`web/frame/index.html`, `web/frame/frame.css`).
- Set unique `<title>` elements in `web/dashboard/index.html` and `web/demo/index.html`.
- Added shared base-layer `cursor: pointer` / `cursor: not-allowed` rules in `site/app/globals.css`.
- Added `:active` and `:disabled` styles in `web/{dashboard,demo,frame}/*.css`.
- Added a Pause/Play motion toggle button to `site/components/hero.tsx` and `data-paused` handling in `site/app/page.module.css`.

### Non-Text Contrast (#20-#21, verified with `contrast-check.py`)
- Site dark `--line-strong`: `#585553` (2.84:1 / 2.57:1) to `#6d6966` (3.86:1 on `#000000`, 3.50:1 on `#101010`).
- Site/web light `--line-strong`: `#b7a68f` (2.02:1 / 2.28:1) to `#85745f` (3.84:1 on `#f3ecdf`, 4.34:1 on `#fffaf3`).
- Web dark `--line-strong`: `#53473c` (2.09:1 / 1.96:1) to `#75685b` (3.48:1 on `#14110e`, 3.27:1 on `#1c1814`).
- Replaced the 28%-opacity focus ring on `.omnibox-form:focus-within` with solid `2.5px solid var(--focus)` (`site/app/globals.css`).

### Mobile, Tap Targets, Themes & Resilience (#22-#33)
- Added `<meta name="viewport" content="width=device-width, initial-scale=1.0">` and `<meta name="color-scheme" content="light dark">` to `web/dashboard/index.html`.
- Added `overflow-wrap: anywhere` to `#admin-list li` (`web/dashboard/dashboard.css`).
- Raised interactive controls to `2.75rem` (44px) minimum across `web/{dashboard,demo,frame}/*.css`, `site/app/globals.css`, and `site/app/docs/docs.css`, and fixed `@media (pointer: coarse)` on `.theme-toggle-btn`.
- Added forced-colors styles for `.remote-location`, `.remote-banner`, and `#remote-canvas:focus-visible` (`web/frame/frame.css`).
- Added in-flight button disabling, `.catch()` handling, empty-tx formatting, ellipsis, and missing-helper error messaging in `web/dashboard/dashboard.js`.
- Disabled `#go-button` and displayed `"Connecting…"` during form submit navigation in `web/frame/frame.js`.
- Keyed `UserRow` on `row.id` instead of `${row.id}:${row.remaining}` so save confirmation stays visible (`site/components/admin-directory.tsx`).
- Added `aria-busy={loading}` on the `/demo` gate card while checking session (preserving SSR HTML for `agent-readiness.test.mjs`).
- Added an empty-`origin` check before submitting in `site/components/feedback-form.tsx`.

### Performance & Design Direction (#34-#36)
- Added `<img src="/horizon.webp" width={1440} height={610} alt="" fetchPriority="high" />` in `site/components/hero.tsx` for preload-scanner discovery.
- Added default `width="100%" height="600"` dimensions to `web/embed/WormholeFrame.tsx`, `web/react/WormholeFrame.js`, and `web/embed/wormhole-frame.js`.
- Added `DESIGN.md` at the repository root documenting palette, typography, elevation, radii, accessibility, and motion dials.

### Copywriting, Em Dashes & Factual Alignment (#37-#66, #69, #81-#89)
- Removed all em dashes across `site/`, `web/`, and `README.md` (0 remaining outside Next.js auto-generated `site/AGENTS.md`).
- Replaced `unlock`/`unlocked` and `seamlessly` buzzwords (0 remaining in audited files).
- Updated generic labels (`Try demo` to `Open demo`, `Explore` to `Read`, `Discover` to `Inspect`).
- Removed unsourced timing/line-count claims (`under two minutes`, `60 seconds`, `about 50 lines`), aligned demo and OpenGraph/Twitter descriptions with v2 encrypted tunnel + browser-side HTML/CSS/JS rewriting, updated `site/app/changelog/page.tsx` and `site/lib/markdown-pages.ts` to reference `VERSION`, updated `site/lib/docs-nav.ts` to `v2 Overview`, removed the 10 `✅` emoji from `site/content/docs/roadmap.md`, softened `SERVER-ONLY`/`ONLY` all-caps prose in agent instructions/prompts, and replaced the unverified GitHub/Microsoft popup claim with generic OAuth/IdP popups in `site/components/oauth-architecture.tsx`.

### Visual Chrome, Motion & Minor UI Polish (#67-#80, #90-#100)
- Removed graph-paper and dot-grid overlays from `globals.css`, `docs.css`, `oauth-architecture.module.css`, `session-walkthrough.module.css`, `web/demo/demo.css`, and `web/frame/frame.css`.
- Flattened static uppercase eyebrow pills (`.badge`, `.eyebrow`, `.demo-mark`, `.docs-toc-cta-badge`) and removed `SparklesIcon` from `docs-shell.tsx`.
- Removed decorative 3-dot window chrome (`.bezel-dots` hidden, removed from `web/demo/index.html` and `web/react/index.html` along with static `https://fixture.local/page` bar) and `.doc-code-dot`.
- Flattened `.secret-reveal-box` / `.secret-value` and `.demo-gate-box` nested borders.
- Removed soft card drop shadows from `web/demo/demo.css` and `web/frame/frame.css`, toned down `.orbits` behind `.plan`, and replaced `.signin` tint gradient with solid `--bg-raised`.
- Gated `session-walkthrough.tsx` `scrollTo` smooth scroll and `docs.css`/`session-walkthrough.module.css` transitions on `prefers-reduced-motion`, and hid light-mode `glint`/`meteor` layers in `page.module.css`.
- Fixed feedback form prose inputs to use `--font-sans`, changed `.form-error` to `--bad-ink`, raised sub-12px micro-type to `0.75rem`/`12px`, added sr-only clipping to `.feedback-empty-notice`, wrapped bare `pre.code-card-pre` blocks on `/cli` and `/sdk` in `.code-card`, added distinct `<nav>` labels and `aria-controls` on docs mobile menu, scoped `aria-live="polite"` in `status-panel.tsx`, removed duplicate `aria-labelledby` in `admin-directory.tsx`, switched `hasBrowserWallet()` to `useSyncExternalStore`, added `window.confirm()` guards on secret rotate / domain remove / clear all domains, persisted docs task-list checkboxes in `localStorage`, and pinned `react@19.3.0` / `react-dom@19.3.0` in `web/react/index.html`.

### Code Comments Only (#102-#106)
- Cleaned decorative dashed banners, numbered workflow narration, obvious empty-catch echoes, stiff JSX/JS labels, and the leftover `if (googleHandoff)` refactor comment across `server/src/`, `web/{rewriter,js-rewriter,frame/frame}.js`, `site/lib/{docs,status}.ts`, `site/components/{oauth-architecture,oauth-graphics}.tsx`, `cli/bin/wormhole.mjs`, and `scripts/lb/bin/wormhole-lb.mjs`. Zero executable code changes in comment-only files.

## Verification

- `npm --prefix site run lint`: PASS (0 errors, 0 warnings)
- `npm --prefix site run build`: PASS (41/41 routes generated)
- `npm --prefix site test`: PASS (8/8 tests against live built Next.js server)
- `node --test web/frame/frame.test.mjs web/js-rewriter.test.mjs web/rewriter.test.mjs`: PASS (43/43)
- `node --test web/react/WormholeFrame.test.mjs cli/wormhole.test.mjs`: PASS (6/6)
- `make -C server/src/http` (`g++ -std=c++20 -Wall -Wextra -Werror`): PASS (rebuilt `wormhole.exe` with `WORMHOLE_VERSION "2.3.8"`)
- Em-dash scan (`site/`, `web/`, `README.md`, excluding auto-generated `site/AGENTS.md`): 0 remaining
- Buzzword scan (`unlock`, `unlocked`, `seamless`, `seamlessly`): 0 remaining

## Intentionally Preserved / Residual Notes

- `site/AGENTS.md` was left untouched because `next dev` automatically regenerates it.
- Homepage strings asserted by `site/tests/agent-readiness.test.mjs` (`System Topology`, `Handoff Flow`, `Cookie Boundary`, `Embed.`, `Tunnel.`, `Rewrite.`) were kept intact so live contract tests stay green.
- `site/lib/release.ts` historical `v2.2.1` email note was preserved as historical changelog record.
- `R-35` note: automated builds, lint, contrast checks, and live SSR tests ran cleanly; manual interactive browser click-through was not executed in this environment.
