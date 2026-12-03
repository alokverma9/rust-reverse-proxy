---
# Design tokens (OpenDesignMD format — https://opendesignmd.com/design-md-template/)
# Scope: developer-facing surfaces only (terminal, logs, docs, diagrams, Grafana, social image). Ferrogate ships NO web UI.
name: Ferrogate
colors:
  canvas: "#0B0D10"
  surface: "#12161B"
  elevated: "#181D24"
  ink: "#E6E8EB"
  muted: "#8A93A0"
  hairline: "#232A33"
  primary: "#E07B39"
  on-primary: "#0B0D10"
  success: "#3FB68B"
  warning: "#E5A93B"
  danger: "#E5484D"
  info: "#4C9AFF"
  light-canvas: "#FFFFFF"
  light-ink: "#0F1419"
  light-muted: "#5B6572"
  light-hairline: "#E3E7EC"
  light-primary: "#B4531A"
typography:
  family-mono: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
  family-sans: "Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
  display: { size: 48px, weight: 700, line-height: 1.1, tracking: -0.02em }
  heading: { size: 24px, weight: 600, line-height: 1.25 }
  body: { size: 16px, weight: 400, line-height: 1.55 }
  code: { size: 14px, weight: 400, line-height: 1.5 }
rounded:
  sm: 4px
  md: 8px
  full: 9999px
spacing: [4, 8, 12, 16, 24, 32, 48, 64]
---

# How Ferrogate is designed

> **Visibility:** PRIVATE spec. **Feeds:** `deploy/grafana/**`, `docs/**` diagrams, README visuals, CLI/log formatting, repo social preview.
> **Source of the format:** [OpenDesignMD](https://opendesignmd.com) `DESIGN.md` template (frontmatter tokens + Overview, Colors, Typography, Layout, Elevation, Shapes, Components, Responsive, Do's/Don'ts, Notes for agents).
> **Note:** this project has no frontend. The design system exists so every *visible* artifact (terminal output, dashboards, docs, diagrams) feels like one product.

## Overview

A quiet, technical, infrastructure-grade look: **near-black canvas, light-gray text, one copper accent** used only for emphasis and primary identity. Dense but readable; information over decoration. The tone is calm and precise — closer to an operations console than a marketing page. Structure borrows from the *Developer tools / Dashboard / Technical / Dense* patterns on OpenDesignMD (e.g. near-black canvases with a single accent color, as seen in entries such as linear.app and sentry.io); **no brand assets, names, or palettes are copied** — the tokens above are original.

Key characteristics
- Dark-first, with a light variant for docs/diagrams (accent darkened for contrast).
- One accent (copper) — never two competing accents.
- Status colors carry **semantic** meaning only (ok / warn / fail / info) and are never the *only* signal (always paired with text or icon shape).
- Monospace for anything machine-like (config, logs, metrics, CLI); sans for prose.

## Colors

| Token | Dark value | Light value | Use |
|---|---|---|---|
| canvas | `#0B0D10` | `#FFFFFF` | Page / panel background |
| surface | `#12161B` | `#F6F8FA` | Cards, panels, code blocks |
| elevated | `#181D24` | `#FFFFFF` + hairline | Popovers, hovered rows |
| ink | `#E6E8EB` | `#0F1419` | Primary text |
| muted | `#8A93A0` | `#5B6572` | Secondary text, axis labels |
| hairline | `#232A33` | `#E3E7EC` | Borders, dividers |
| primary | `#E07B39` | `#B4531A` | Brand mark, links, key highlights |
| success | `#3FB68B` | `#1F8F68` | Healthy, ok, closed |
| warning | `#E5A93B` | `#A66F00` | Degraded, half-open |
| danger | `#E5484D` | `#C62F34` | Failing, open, 5xx |
| info | `#4C9AFF` | `#1F6FD6` | Neutral information |

Contrast (computed, verify with a checker): ink/canvas ≫ 7:1; muted/canvas ≈ 6:1; primary/canvas ≈ 6.5:1; light-primary/white ≈ 5:1. Never put `muted` text on `elevated` smaller than 14 px without re-checking.

**Chart series palette (color-blind-safe, Okabe–Ito):** `#E69F00 #56B4E9 #009E73 #F0E442 #0072B2 #D55E00 #CC79A7`. Use in this order; the accent copper is **not** used for series.

**Rules:** accent only on one focal element per view; red/green never the sole distinction (add labels or shapes); no gradients, glows, or drop shadows.

## Typography

- **Mono:** JetBrains Mono (fallback system monospace) — terminal, config, logs, metrics, code blocks, diagrams.
- **Sans:** Inter (fallback system-ui) — docs prose, social image, Grafana titles.
- Scale: display 48/1.1 (social image only) · heading 24/1.25 · body 16/1.55 · code 14/1.5 · small 13/1.4 muted.
- Docs on GitHub render with GitHub's fonts; this scale applies to images and dashboards you control.

## Layout

- Spacing scale 4 · 8 · 12 · 16 · 24 · 32 · 48 · 64.
- **Grafana grid:** 24 columns; stat row height 4; chart row height 8; 16 px gutters.
- **Diagrams:** max 900 px wide, ≥ 14 px text at 100 % zoom, left-to-right flow, ≤ 12 nodes per diagram (split otherwise).
- **README:** one H1, short intro, scannable H2 sections, tables for catalogs, no wall of text > 6 lines.

## Elevation & depth

Flat. Separation by **space and 1 px hairlines**, never shadows. Code blocks use `surface` fill + hairline border. Nothing floats.

## Shapes

Radius `sm` 4 px (badges, inputs in images), `md` 8 px (panels, cards, code blocks), `full` for status dots. Status dot: 8 px circle **plus** a text label.

## Components

### Terminal output (CLI & pretty logs)
- Use the **16-color ANSI palette** (respects user themes) — not truecolor. Mapping: success → green, warning → yellow, danger → red, info → cyan/blue, muted → dim/bright-black, accent → bright-yellow/orange **only** for the program name in `--version`.
- **Honor `NO_COLOR`**, `TERM=dumb`, and non-TTY (no color, no spinners, no cursor control).
- Status line format: `<level> <target>: <message> key=value …` (pretty mode); JSON mode is never colored.
- Error block: see `CONTENT.md` §7 (file:line:col, source line, caret, hint).
- Tables (`print-config`, `check` summary): aligned columns, no box-drawing in non-UTF-8 locales.

### Grafana dashboard (`deploy/grafana/dashboards/ferrogate.json`)
| Row | Panels |
|---|---|
| 1 — Golden signals (stats) | Requests/s · 5xx ratio · p99 latency · Active connections · Healthy backends (n/total) |
| 2 — Traffic | Latency p50/p90/p99 (time series) · Requests by status class (stacked) · Outcomes (stacked) |
| 3 — Backends | In-flight per backend · **Health state timeline** (green/red) · **Breaker state timeline** (closed green / half-open amber / open red, with text mapping) |
| 4 — Protection | Rate-limited/s · Tracked keys · Retries/s |
| 5 — Platform | TLS handshakes (ok/failed by version) · Config reloads (applied/rejected) · Forced closes · Task panics |

Rules: unit on every axis; thresholds use success/warning/danger tokens; value mappings show **text** (`closed`, `open`) not just color; panel titles are sentences in sentence case; variables: `$upstream`, `$route`; default time range 1 h, refresh 10 s; dashboard `uid` stable (`ferrogate-overview`).

### Diagrams (Mermaid in docs)
Use `flowchart LR`/`sequenceDiagram`/`stateDiagram-v2`. Don't hard-code colors unless needed; if styled: nodes `surface`/hairline, emphasis node primary border, failure paths `danger` dashed. Provide a text description under each diagram for accessibility.

### Badges (README)
CI status · latest release · license · (optional) Rust version. `flat` style, max 4 badges, no vanity badges.

### Social preview (GitHub, 1280×640)
`canvas` background · wordmark `ferrogate` in Inter 700 · one-line tagline in `muted` · small flow glyph (client → gate → three backends) in `ink` with a single `primary` stroke on the gate. No gradients, no stock imagery.

### Logo / wordmark
Text-only wordmark in JetBrains Mono, lowercase `ferrogate`, accent on the **`gate`** substring. No icon required for v1.

## Responsive behavior

- Docs/README must be legible on a phone-width GitHub view: tables ≤ 5 columns or wrapped in code blocks; diagrams ≤ 900 px and readable when scaled.
- Grafana dashboard: panels reflow at 1280 / 768 widths (stat row collapses to 2×3).

## Do's and don'ts

**Do**
- Keep one accent; let status colors mean status.
- Pair color with text (`healthy`/`open`) and shape.
- Prefer tables and short sentences.
- Keep output scriptable (stable keys, no decoration in JSON/metrics).

**Don't**
- Add gradients, glows, emojis in logs/CLI output, or ASCII-art banners.
- Use red/green as the only difference.
- Style machine output (metrics, JSON) — styling is for human surfaces only.
- Copy another brand's logo, name, or exact palette from OpenDesignMD references.

## Notes for coding agents

- Use these tokens verbatim; if a value is missing, choose the nearest token — don't invent colors.
- Any new human-facing output must follow *Terminal output* rules (NO_COLOR, non-TTY).
- Changing a token requires a `DECISIONS.md` entry; update Grafana JSON + diagrams in the same PR.
- To compare against a real reference, you may download a design from OpenDesignMD (e.g. `https://opendesignmd.com/designs/linear-app/DESIGN.md`), read only for structure/tokens ideas, and record in `TRACK.md` which one you consulted. Do not commit it.
