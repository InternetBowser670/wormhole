# Wormhole Design Direction

## Identity & Mood

Wormhole is a developer-facing hosted web proxy and iframe embedding API. Its visual identity pairs a warm obsidian dark default with a warm cream light mode, anchored by a horizon-and-ridge illustration motif and a restrained terracotta accent.

Dial: ENERGY 2 / RHYTHM 3 / MOTION 2

## Color Palette

Core neutrals and one accent per theme (2 core + 1 accent):

- **Dark theme (default)**
  - `--bg`: `#000000`, `--bg-raised`: `#101010`, `--bg-sunken`: `#080808`
  - `--ink`: `#faf9f8`, `--muted`: `#c0bdbc`
  - `--line`: `#292828`, `--line-strong`: `#6d6966` (WCAG 1.4.11 >= 3:1 non-text contrast)
  - `--accent-fill`: `#ffa473`, `--accent-hover`: `#ffbd9a`, `--accent-ink`: `#1d0a02`, `--link`: `#ffad82`, `--focus`: `#ffae82`
- **Light theme (`[data-theme="light"]`)**
  - `--bg`: `#f3ecdf`, `--bg-raised`: `#fffaf3`, `--bg-sunken`: `#eae1d1`
  - `--ink`: `#1c1612`, `--muted`: `#52473d`
  - `--line`: `#d4c8b6`, `--line-strong`: `#85745f` (WCAG 1.4.11 >= 3:1 non-text contrast)
  - `--accent-fill`: `#9a3412`, `--accent-hover`: `#7f2a0e`, `--accent-ink`: `#fff7ed`, `--link`: `#8f300f`, `--focus`: `#9a3412`
- **Static `web/` dark theme (`prefers-color-scheme: dark`)**
  - `--bg`: `#14110e`, `--bg-raised`: `#1c1814`, `--bg-sunken`: `#0e0c0a`
  - `--line-strong`: `#75685b` (WCAG 1.4.11 >= 3:1 non-text contrast)

Semantic status tokens (`--ok-*`, `--warn-*`, `--bad-*`) are reserved for real operational state and always paired with explicit text labels.

## Typography

- **Primary sans:** `Geist` (`site/app/fonts/geist-latin.woff2`) with system fallback, chosen for crisp technical legibility at UI and prose sizes.
- **Monospace:** `ui-monospace, "Cascadia Code", "Segoe UI Mono", monospace`, reserved for code, routes, tokens, IDs, and tabular metrics (not prose inputs).
- **Minimum size floor:** `0.75rem` (12px) for UI labels and metadata.
- **Line measure:** `max-inline-size: 64ch` on body paragraphs.

## Layout, Elevation & Motion

- **Flat, structural surfaces:** Prefer whitespace, subtle 1px hairline rules, and sunken background contrast over nested bordered boxes or heavy drop shadows.
- **No stock grid noise:** Keep diagram stages and empty screens clean solid surfaces rather than graph-paper or dot-grid overlays.
- **Radii:** `--radius-card` (`0.75rem`), `--radius-control` (`0.5rem`), `--radius-pill` (`999px`) reserved for primary CTAs and live status chips.
- **Touch targets & focus:** Minimum `44x44px` (`2.75rem`) on interactive controls; global `2.5px var(--focus)` `:focus-visible` indicator across links, buttons, inputs, selects, textareas, and summaries; base-layer `cursor: pointer`.
- **Glassmorphism:** Single modal backdrop scrim (`docs-search-backdrop`), never on cards or navigation bars.
- **Motion:** Hero ambient effects run only under `prefers-reduced-motion: no-preference`, hide pale glint/meteor layers in light mode, and provide an explicit pause control. CSS transitions and JS smooth scrolling honor `prefers-reduced-motion: reduce`.
