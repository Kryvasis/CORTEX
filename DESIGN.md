---
name: "Cortex"
description: "A quiet field console for configuration assurance, with a preserved cinematic network-observatory introduction."
colors:
  bg: "#0a1113"
  bg-deep: "#070d0f"
  surface: "#101a1d"
  surface2: "#152126"
  surface3: "#1d2b30"
  border: "#233238"
  border-strong: "#36494f"
  text: "#eaf1ee"
  text-dim: "#a7b8b5"
  text-faint: "#7f9391"
  accent: "#d7a45f"
  accent-hover: "#e7bb80"
  accent-ink: "#15100a"
  green: "#8cbaa2"
  red: "#d68d80"
  yellow: "#d7a45f"
  field: "#0b1416"
  table: "#0d171a"
  focus: "#d7a45f"
  selection: "#d7a45f"
  scrollbar: "#36494f"
  brand-ring: "#8cbaa2"
  choice-selected: "#d7a45f"
  choice-border: "#36494f"
  choice-control: "#a7b8b5"
  benchmark-selected: "#d7a45f"
  benchmark-border: "#36494f"
  metric-icon: "#7f9391"
  review-icon: "#d7a45f"
  outcome-pass: "#8cbaa2"
  outcome-fail: "#d68d80"
  outcome-other: "#5d706f"
  intro-ink: "#090a0a"
  intro-ink-deep: "#090a0a"
  intro-surface: "#121414"
  intro-surface-raised: "#191b1b"
  intro-text: "#f0f2ef"
  intro-muted: "#b2b8b4"
  intro-faint: "#a2aaa5"
  intro-mesh: "#929e96"
  intro-signal: "#bfc9c2"
  intro-exception: "#a89d98"
typography:
  display:
    fontFamily: "Avenir Next, Segoe UI Variable Display, Segoe UI, sans-serif"
    fontWeight: 400
    lineHeight: 1.08
    letterSpacing: "-.035em"
  headline:
    fontFamily: "Avenir Next, Segoe UI Variable Text, Segoe UI, sans-serif"
    fontSize: "42px"
    fontWeight: 500
    lineHeight: 1.25
    letterSpacing: "-.02em"
  body:
    fontFamily: "Avenir Next, Segoe UI Variable Text, Segoe UI, system-ui, sans-serif"
    fontSize: "14px"
  label:
    fontFamily: "Avenir Next, Segoe UI Variable Text, Segoe UI, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 600
    lineHeight: 1.4
  mono:
    fontFamily: "JetBrains Mono, SFMono-Regular, Consolas, monospace"
rounded:
  flat: "0px"
  intro-control: "1px"
  legend: "2px"
  choice: "4px"
  badge: "5px"
  file-button: "6px"
  segment: "7px"
  field: "8px"
  control: "8px"
  inset: "10px"
  stat: "12px"
  card: "14px"
  overview: "14px"
  nav-item: "0px"
  nav-rail: "0px"
spacing:
  tight: "4px"
  small: "8px"
  control-gap: "12px"
  grid-gap: "14px"
  panel-gap: "20px"
  panel: "24px"
  overview-panel: "26px"
  section: "28px"
  workspace-bottom: "116px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.accent-ink}"
    rounded: "{rounded.control}"
    padding: "9px 16px"
  button-primary-hover:
    backgroundColor: "{colors.accent-hover}"
    textColor: "{colors.accent-ink}"
  button-secondary:
    backgroundColor: "transparent"
    textColor: "{colors.text}"
    borderColor: "{colors.border-strong}"
    rounded: "{rounded.control}"
    padding: "9px 16px"
  navigation-active:
    backgroundColor: "transparent"
    textColor: "{colors.text}"
    underline: "{colors.accent}"
    rounded: "{rounded.nav-item}"
    padding: "0"
  card:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.card}"
    padding: "24px"
  overview-panel:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.overview}"
    padding: "26px"
  input:
    backgroundColor: "{colors.field}"
    rounded: "{rounded.field}"
  badge:
    backgroundColor: "{colors.surface2}"
    rounded: "{rounded.badge}"
    padding: "4px 8px"
---

# Design System: Cortex

## Overview

**Creative North Star: "The Field Console"**

Cortex pairs a preserved cinematic network observatory with a quiet, human instrument panel for assessors. The workspace is ink-blue charcoal, chalk text and one warm signal amber — not a neon terminal. Evidence, readable task state and a single honest outcome moment take priority over decorative telemetry.

The introduction preserves its quiet masthead, large left-aligned statement, geographic mesh and circular entry action. Its supplied Pioneer science composition and global signal model are preserved without importing proprietary imagery or agricultural content. The user-approved color adjustment keeps the introduction's graphite palette while preserving layout and animation. `frontend/src/scene.css` scopes the intro colors and gradient; `frontend/src/components/ThreatField.jsx` reads its inherited canvas color tokens once per mount. `frontend/src/workspace.css` owns the base workspace skin; `frontend/src/atelier.css` is the final finish layer loaded after it and scoped to `.workspace-shell`. Do not modify the approved introduction while restyling the workspace.

**Key Characteristics:**

- A sticky 74px navigation rail with a sliding amber underline, not a filled selection pill.
- Editorial page headers, hairline-separated metrics and one level of surface depth.
- Two-column collection: evidence on the left, assessment context on the right.
- A single outcome-ring draw, route reveal and nav-indicator motion; all transform, opacity or stroke only.
- Compact local typography, honest metrics and visible recovery paths.
- Preserved cinematic introduction with one global signal model.
- Functional motion disabled by the reduced-motion preference.

## Colors

The workspace is an ink-blue charcoal system with chalk text and one warm amber signal. Frontmatter values are normative; `intro-*` roles belong only to the preserved opening.

### Primary

Amber is the only active/focus/progress signal, paired with dark accent-ink on primary actions. Active navigation is chalk text with an amber underline; white is never a selection fill. Focus is a 2px amber outline, not a glow.

### Neutral

Background, surface, surface2 and surface3 establish one level of tonal separation. Border and border-strong distinguish fields and dividers. Text-dim and text-faint carry supporting information down to 11px, never below. Field and table backgrounds sit between the canvas and panels. Selection, scrollbar, brand-ring and icon colors follow the frontmatter roles.

### Semantic colors

Muted sage, brick and amber carry success, failure and caution with text. Outcome pass/fail/other are a separate subdued chart palette paired with legends and counts. Choice and benchmark selected borders/fills indicate actual selection, not decoration.

**The Evidence Rule.** Never manufacture alerts, people, histories, telemetry or a compliance certification to populate this visual system.

The introduction uses a static radial gradient centered behind the globe: surface-raised at 0%, surface at 36%, and ink-deep at 74%. Its neutral white text, muted sage/silver mesh and warm-gray exception paths match the dashboard palette. The entry button and vertical wipe share those neutrals. Scope these colors to `.intro-experience`; animation timing, geometry, copy and dashboard colors remain unchanged.

## Typography

Avenir Next with Segoe UI Variable/system fallbacks is the workspace display and body family; no remote font is added. Page titles use the frontmatter display role at `clamp(30px, 3.1vw, 42px)`, weight 400 and tight tracking, reducing to 30px on narrow screens. Descriptions use 13px/1.7 with a 68ch maximum. Section headings use 19px/1.3 at weight 500; collection section titles use 16px/1.3. Navigation and buttons are compact sentence-case text. Overview numbers use 42px weight 300; technical evidence and identifiers retain JetBrains Mono/SFMono-Regular/Consolas. No metadata is smaller than 11px and decorative all-caps eyebrows are removed.

Bahnschrift Condensed with Arial Narrow/Segoe UI fallback remains the cinematic statement family. Its source display size is `clamp(58px, 6.3vw, 104px)`; this responsive expression stays outside the frontmatter dimension schema. Preserve the introduction's local display role, compact mono labels, uppercase scene hierarchy and orchestrated appearance.

## Layout

The root opens a standalone full-viewport introduction with copy left and global model right. Open workspace changes state through the preserved wipe and enters `/dashboard` (Overview), not content below the intro. `/upload` is Upload & collect; `/system` contains system diagnostics. Results, Devices and Training remain separate routes. Direct workspace links bypass the introduction; `/website` redirects to `/upload?source=website`.

The workspace navigation is sticky at 74px; navigation and content share a centered maximum of 1440px with 48px side gutters. Desktop links share one row with an animated accent underline. Overview uses a `.92fr/1.12fr/.96fr` metric layout with an editorial header, followed by one continuous four-stage process rail and a device preview. Collection uses a `1.35fr/.65fr` evidence/context grid with grouped fieldsets and progressive disclosure for device details. Common panels use 24px padding; overview panels use 26px. Nested panels flatten into border-top separators rather than stacked card shells. Natural document scrolling remains canonical; tables own horizontal scrolling. The optional Runtime launcher is compact and fixed bottom-right.

At 1180px gutters reduce to 28px, secondary nav metadata hides and collection becomes one column. At 1020px overview metrics, result stats and process stages become two columns and session context wraps. At 760px navigation becomes a horizontally scrollable strip, gutters become 16px, forms become one column and metrics use two columns with the compact pair spanning the row. At 480px overview, metrics and workflow become one column, grid pairs stack and benchmark choices stack. The introduction keeps its incumbent narrow-screen globe/copy/action arrangement in one locked viewport.

## Elevation & Depth

Workspace depth is tonal rather than shadow-driven: ink-blue containers against a deep canvas, with darker inset fields and quiet borders. A single low-contrast radial wash sits behind the header; it is not a gradient system. The sticky nav uses functional backdrop blur for legibility over scrolled content. No decorative neon, glow or card-shadow scale. The inherited transient toast shadow is `0 20px 60px rgba(0, 0, 0, 0.34)`; this is not a card-elevation scale. Intro depth continues to come from the globe's geometric projection and variable line opacity.

## Shapes

Workspace surfaces are disciplined, not uniform: controls and fields 8px, main cards 14px, overview panels 14px, stat cards 12px, tables 10px, segmented switches 10px with 7px selected segments, badges 5px and legend swatches 50%. Navigation has no outer rail or active pill; its only selection mark is a 2px underline. Nested cards intentionally flatten to zero radius and become separators. Circular radios, outcome rings and the brand glyph retain meaningful circular geometry.

The introduction retains the original circular model and entry action and its incumbent square control language. Circular source shapes use `border-radius: 50%`; this percentage stays outside the frontmatter dimension schema. Its old circle exclusivity does not prohibit rounded workspace surfaces.

## Components

### Navigation

Seven plain-language route links sit in the sticky rail. Current navigation is chalk text with an amber underline that scales in from the left; no filled pill is used. Hover brightens the text without moving layout. Desktop links fill the 74px rail; narrow links are at least 34px in a horizontally scrollable strip. Focus is a 2px accent outline offset 3px. The Cortex brand links to Overview; a quiet status dot and “Local assessor workspace” label hide below 1180px. Assurance remains in primary navigation because it is the visible claim-boundary and receipt-verification surface used in the judge walkthrough.

### Buttons and fields

Primary actions use amber fill with dark accent-ink; secondary actions are transparent with a strong hairline border. Both have at least 42px height and 9px 16px padding. Hover raises tonal contrast by 1px of lift and a warmer fill, without a decorative glow. Disabled buttons use .45 opacity and no transform. Inputs have persistent sentence-case labels, strong borders, darker field fill, 13px text and stable validation dimensions. Focus is a 2px amber outline plus a 3px amber field ring. Errors use `.field-error` inline text and `aria-invalid`, never inline color-only styling.

Collection choices and framework controls expose actual selected state through amber segment fills or subdued amber borders/fills. Selected buttons retain `aria-pressed`; source controls lock during collection. The collection form separates evidence from context: file/paste/fetch lives in the primary column, session/device/parser details in the secondary column, and optional device metadata in a disclosure. File upload remains recommended and live collection explicit. Credentials remain masked with user-controlled reveal, request-scoped and cleared after successful collection or leaving the mode. Preserve existing known-host, PEM-key and public-destination trust-boundary explanations. Public website observations remain in their own form/results within Upload & collect, without device metadata or compliance scoring.

### Panels, tables and status

Main task regions use one level of rounded ink-blue panels; nested sections use rules and whitespace. Statistics are tonal cards with large light numerals; groups inside panels use hairline separators. Tables retain semantic markup, 13–15px cells and horizontal overflow containment; header text wraps instead of forcing wide scroll. Badges are compact rounded text labels, not the former underlined-only status words. Empty states provide a next action; error feedback retains text and red treatment. The outcome ring renders actual counts with textual legends rather than implied certification, and draws once using stroke-dashoffset.

### Runtime evidence console

The shared runtime console is optional operational instrumentation for collection and ingestion. A compact fixed Runtime launcher follows the active assessment across workspace routes and reports its textual state plus confirmed event count without entering the page layout. It is closed by default. User activation opens a right-side, non-modal evidence drawer, leaving the underlying workspace usable. The drawer follows a restrained Ubuntu/Kali shell convention: one title bar and timestamped prompt, command and output pairs. It does not repeat operation metadata, job gutters, branch glyphs, banners or buffer statistics. Every visible entry represents a backend-recorded stage. Commands are sanitized representations of the real API, collection and Java-helper operations. Raw configuration lines, credentials, tokens, temporary paths and secret values never enter the trace. Never add invented PIDs, network traffic, threat claims or decorative terminal activity merely to make this surface appear busier.

The drawer has explicit Close, pause/resume and copy-trace controls. Close and Escape dismiss it and return focus to the Runtime launcher; this documented non-modal variant does not trap focus or isolate the background. Pause stops refresh without stopping the assessment. Copy exports only the sanitized visible trace. Empty, live, success, partial, cancelled, error and unavailable states use text in addition to semantic color. The trace is bounded, session-scoped, atomically persisted and treated as operational metadata rather than hash-chain evidence.

### Motion

Workspace routes arrive once over 420ms with `cubic-bezier(.16, 1, .3, 1)`, fading from 0 opacity and rising 10px; a 58px accent rule draws over 620ms. The active nav underline scales over 260ms. The outcome ring draws once over 900ms using per-segment `stroke-dashoffset`. The requested runtime drawer enters once from the right over 240ms; new runtime lines arrive once over 160ms with a 3px vertical settle. Button/navigation color, background, border and transform transitions take 160–180ms. Input focus transitions take 160ms. Progress values update without animating layout width; zero is rendered as zero, without a decorative minimum fill. No perpetual workspace animation is introduced. Reduced motion removes workspace animations and transitions and resets scroll behavior to auto. Forced-color mode adds system-color panel borders and a highlighted current-navigation underline.

The Canvas globe remains capped near 24 FPS and device pixel ratio 1.25, pauses in hidden tabs and keeps pointer movement outside React state. Intro elements arrive in one orchestrated sequence; the circular action rotates slowly. The preserved 760ms top-to-bottom solid-color wipe is owned by `.intro-wipe`/`workspace-wipe` in `frontend/src/scene.css`. Reduced motion freezes ambient intro animation and opens the workspace immediately while preserving state feedback.

## Do's and Don'ts

### Do:

- Do keep the workspace finish layer scoped to `.workspace-shell` and preserve the opening animation and globe.
- Do use one level of ink-blue panels, hairline dividers and a single amber accent.
- Do pair semantic color and chart marks with readable labels and actual evidence.
- Do keep metadata at 11px or larger and sentence case throughout the workspace.
- Do preserve workflow behavior, keyboard focus, reduced motion and narrow-screen scrolling.

### Don't:

- Don't change the approved introduction while restyling workspace routes.
- Don't stack nested card shells, add stacked field walls or reintroduce filled white navigation pills.
- Don't introduce fake telemetry, decorative neon, purple gradients, glass or glow.
- Don't treat a pass rate or local assessment as production security certification.
- Don't animate tables, errors or controls in ways that displace the user's workflow.
