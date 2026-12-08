---
title: latticegate.dev design
status: living document
---

# latticegate.dev design

The site reads like a carefully set technical report: the promise and its
limits side by side, evidence before claims. It refuses the category's
defaults (dark neon hero, gradient glow, rows of feature cards, logo walls,
invented metrics).

## Colour

Ink on cool paper, one cobalt accent used sparingly: focus rings, the origin
of the lattice mark, the release-status dot, link hover, and literals in code.
Tokens are OKLCH custom properties in `src/styles.css`; dark mode follows
`prefers-color-scheme` (no toggle). The sRGB equivalents for
images, the manifest and `theme-color` are in `src/brand/colours.ts`.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--background` | `oklch(0.985 0.003 255)` | `oklch(0.185 0.014 265)` | paper |
| `--foreground` | `oklch(0.235 0.022 265)` | `oklch(0.935 0.006 255)` | ink, primary buttons |
| `--muted` | `oklch(0.958 0.006 258)` | `oklch(0.232 0.016 265)` | code blocks, inline code |
| `--muted-foreground` | `oklch(0.47 0.02 262)` | `oklch(0.74 0.014 260)` | secondary text (AA on paper and on `--muted`) |
| `--border` | `oklch(0.885 0.008 260)` | `oklch(0.32 0.016 265)` | rules |
| `--signal` | `oklch(0.48 0.17 263)` | `oklch(0.79 0.105 262)` | the one accent |

## Type

Source Serif 4 (variable weight, Latin subset) for everything that is prose,
headings and controls; Source Code Pro for code, versions, file paths and
other data. Both are self-hosted and preloaded, `font-display: optional`, so
text never shifts. Headings weigh 600 with slight negative tracking; body
text is 17 px with a 72-character measure in the documentation.

## Form

- Hairline rules and ledgers (tables with a strong head rule and light row
  rules) instead of cards; radii stay small (`--radius: 0.4rem`).
- Landing sections are set like a report: the heading and its framing
  sentence in a margin column, the substance beside it.
- Highlighting uses weight for structure (keywords, definitions), the accent
  for literals and the muted ink for comments.
- Callouts from the repository's Markdown render as `Alert` with role
  `note`; warnings get a stronger border and the accent icon.
- Motion: none beyond the components' own open and close transitions.
- Tabs above code and the stack picker follow the reader's choice of
  framework and identity provider across pages. The choice is an attribute
  on `<html>`, set from localStorage by a script in `<head>` before the
  first paint, and CSS shows the chosen panel: nothing moves after the page
  appears. Tabs are line tabs (the active one in ink and semibold, with an
  underline); picker options are chips with a hairline border, the checked
  one in ink on `--accent`. Without JavaScript, code tabs show their first
  panel and step tabs show every panel under its heading.
- The token playground (`/playground`) is set like the landing sections:
  each step's heading in the margin column, its tools beside it. Its fields
  look like `Input` and `Textarea`, its choices are the picker's chips (a
  check mark on the ones that can be combined), results are ledgers, and a
  refusal is set like a warning callout. Every state is said in words, with
  an icon where it helps, never by colour alone. Its stylesheet
  (`src/components/playground/playground.css`) loads on that page only.

## Components

shadcn/ui, Base UI variant (`base-vega`), generated into
`src/components/ui/` and never edited there: appearance changes go through the
tokens above, `className` and wrappers in `src/components/site/`,
`src/components/docs/` and `src/components/landing/`. The shadcn `Sidebar` is
not used because it writes a `sidebar_state` cookie; the documentation
sidebar is a plain link list in a `ScrollArea`, and a `Sheet` on small
screens.

## The mark

Nine points of a two-dimensional lattice spanned by two basis vectors, the
origin in the accent colour (`src/brand/mark.ts`). It is the only lattice
motif, apart from the field of points on the generated Open Graph images.
