// Generates the site's raster images at build time from SVG written in code,
// so the repository holds no binary to maintain: the favicons (SVG, PNG, ICO),
// the touch and manifest icons, and the Open Graph image. Text in the Open
// Graph image is converted to outlines with the same typefaces the page uses,
// so the result does not depend on the fonts installed on the build machine.
//
// In `vite dev` the files are served from memory; in `vite build` they are
// emitted into the client output, next to the prerendered pages.

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { Resvg } from "@resvg/resvg-js";
import type { Plugin } from "vite";
import { colours } from "../src/brand/colours.ts";
import { latticePoint, MARK_RADIUS, markPoints, markSvg } from "../src/brand/mark.ts";
import type { OpenTypeFont, OpenTypeModule } from "./opentype.ts";

const require = createRequire(import.meta.url);
const opentype = require("opentype.js") as OpenTypeModule;

const repoFile = (path: string) => fileURLToPath(new URL(`../../${path}`, import.meta.url));

const loadFont = (specifier: string): OpenTypeFont => {
  const bytes = readFileSync(require.resolve(specifier));
  return opentype.parse(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength));
};

type Asset = { fileName: string; type: string; source: Uint8Array | string };

const png = (svg: string, width: number): Uint8Array =>
  new Resvg(svg, { fitTo: { mode: "width", value: width }, font: { loadSystemFonts: false } }).render().asPng();

/** An ICO file whose images are PNGs (supported by every browser that asks for /favicon.ico). */
const ico = (images: { size: number; data: Uint8Array }[]): Uint8Array => {
  const header = 6 + images.length * 16;
  const total = header + images.reduce((sum, image) => sum + image.data.length, 0);
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  view.setUint16(2, 1, true);
  view.setUint16(4, images.length, true);
  let offset = header;
  images.forEach((image, index) => {
    const entry = 6 + index * 16;
    view.setUint8(entry, image.size >= 256 ? 0 : image.size);
    view.setUint8(entry + 1, image.size >= 256 ? 0 : image.size);
    view.setUint16(entry + 4, 1, true);
    view.setUint16(entry + 6, 32, true);
    view.setUint32(entry + 8, image.data.length, true);
    view.setUint32(entry + 12, offset, true);
    out.set(image.data, offset);
    offset += image.data.length;
  });
  return out;
};

/** Greedy line breaking by advance width. */
const wrap = (font: OpenTypeFont, text: string, size: number, maxWidth: number): string[] =>
  text.split(" ").reduce<string[]>((lines, word) => {
    const last = lines.at(-1);
    if (last !== undefined && font.getAdvanceWidth(`${last} ${word}`, size) <= maxWidth) {
      lines[lines.length - 1] = `${last} ${word}`;
    } else {
      lines.push(word);
    }
    return lines;
  }, []);

const n = (value: number) => (Math.round(value * 10) / 10).toString();

/**
 * Text as one SVG path. The commands are serialised here rather than with
 * opentype.js's toPathData, whose optimiser emits NaN for some glyph runs.
 */
const outline = (font: OpenTypeFont, text: string, x: number, baseline: number, size: number, fill: string) => {
  const d = font
    .getPath(text, x, baseline, size)
    .commands.map((c) => {
      switch (c.type) {
        case "M":
        case "L":
          return `${c.type}${n(c.x)} ${n(c.y)}`;
        case "Q":
          return `Q${n(c.x1)} ${n(c.y1)} ${n(c.x)} ${n(c.y)}`;
        case "C":
          return `C${n(c.x1)} ${n(c.y1)} ${n(c.x2)} ${n(c.y2)} ${n(c.x)} ${n(c.y)}`;
        default:
          return "Z";
      }
    })
    .join("");
  if (d.includes("NaN")) throw new Error(`the outline of "${text}" has an invalid coordinate`);
  return `<path fill="${fill}" d="${d}"/>`;
};

type OgPage = { path: string; title: string; section?: string };

let fonts: { serif: OpenTypeFont; mono: OpenTypeFont } | undefined;
const ogFonts = () => {
  fonts ??= {
    serif: loadFont("@fontsource/source-serif-4/files/source-serif-4-latin-600-normal.woff"),
    mono: loadFont("@fontsource/source-code-pro/files/source-code-pro-latin-500-normal.woff"),
  };
  return fonts;
};

/**
 * The 1200×630 Open Graph image of one page: the mark and the name (and the
 * documentation section), the page's title, and the release status line.
 */
export const openGraphSvg = ({ title, section }: OgPage, version: string): string => {
  const { serif, mono } = ogFonts();
  const c = colours.light;
  const left = 88;
  const width = 1200 - left * 2;

  // A field of lattice points on the right, in the rule colour, with the
  // two basis vectors from the origin drawn in the accent colour.
  const field: string[] = [];
  const fieldOrigin = { x: 858, y: 172 };
  const u = { x: 54, y: 0 };
  const v = { x: 22, y: -36 };
  for (let j = 0; j < 4; j++) {
    for (let i = 0; i < 6; i++) {
      const p = latticePoint(i, j, fieldOrigin, u, v);
      const isOrigin = i === 0 && j === 0;
      field.push(`<circle cx="${p.x}" cy="${p.y}" r="${isOrigin ? 7 : 5}" fill="${isOrigin ? c.accent : c.rule}"/>`);
    }
  }
  const tip = (w: { x: number; y: number }) => `${fieldOrigin.x + w.x},${fieldOrigin.y + w.y}`;
  const basis = `<path d="M${fieldOrigin.x},${fieldOrigin.y} L${tip(u)} M${fieldOrigin.x},${fieldOrigin.y} L${tip(v)}" stroke="${c.accent}" stroke-width="3" stroke-linecap="round"/>`;

  const markScale = 2;
  const mark = markPoints
    .map((p, index) => {
      const x = left + p.x * markScale;
      const y = 60 + p.y * markScale;
      return `<circle cx="${x}" cy="${y}" r="${MARK_RADIUS * markScale}" fill="${index === 0 ? c.accent : c.ink}"/>`;
    })
    .join("");
  const name = outline(serif, "latticegate", left + 84, 116, 44, c.ink);
  const nameWidth = serif.getAdvanceWidth("latticegate", 44);
  const sectionLabel = section ? outline(serif, `/  ${section}`, left + 84 + nameWidth + 18, 116, 44, c.muted) : "";

  // The largest size at which the title fits in three lines.
  const sizes = [76, 68, 60, 54, 48];
  let size = sizes[sizes.length - 1] ?? 48;
  let lines = wrap(serif, title, size, width);
  for (const candidate of sizes) {
    const attempt = wrap(serif, title, candidate, width);
    if (attempt.length <= 3) {
      size = candidate;
      lines = attempt;
      break;
    }
  }
  const leading = size * 1.1;
  const titleTop = 330 - ((lines.length - 1) * leading) / 2 + size * 0.1;
  const titlePaths = lines
    .map((line, index) => outline(serif, line, left - 3, titleTop + index * leading, size, c.ink))
    .join("");

  const status = outline(mono, `${version}  ·  experimental and unaudited  ·  Apache-2.0 OR MIT`, left, 556, 25, c.ink);
  const repo = outline(mono, "latticegate.dev  ·  github.com/BetaBots-LLC/latticegate", left, 590, 21, c.muted);
  const rule = `<rect x="${left}" y="512" width="${width}" height="2" fill="${c.rule}"/>`;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630"><rect width="1200" height="630" fill="${c.paper}"/>${field.join("")}${basis}${mark}${name}${sectionLabel}${titlePaths}${rule}${status}${repo}</svg>`;
};

const readVersion = () => {
  const pkg = JSON.parse(readFileSync(repoFile("packages/latticegate/package.json"), "utf8")) as { version?: string };
  if (!pkg.version)
    throw new Error("packages/latticegate/package.json has no version; the site prints it on every page.");
  return pkg.version;
};

const ogFileName = (path: string) => `og${path === "/" ? "/index" : path}.png`;

const buildAssets = (pages: OgPage[]): Asset[] => {
  const favicon = markSvg({ dot: colours.light.paper, accent: colours.dark.accent, background: colours.light.ink });
  const sizes = [16, 32, 48, 180, 192, 512];
  const raster = new Map(sizes.map((size) => [size, png(favicon, size)]));
  const at = (size: number) => {
    const data = raster.get(size);
    if (!data) throw new Error(`no ${size}px icon was rendered`);
    return data;
  };
  const version = readVersion();
  return [
    { fileName: "favicon.svg", type: "image/svg+xml", source: favicon },
    { fileName: "favicon-32x32.png", type: "image/png", source: at(32) },
    {
      fileName: "favicon.ico",
      type: "image/x-icon",
      source: ico([16, 32, 48].map((size) => ({ size, data: at(size) }))),
    },
    { fileName: "apple-touch-icon.png", type: "image/png", source: at(180) },
    { fileName: "icon-192.png", type: "image/png", source: at(192) },
    { fileName: "icon-512.png", type: "image/png", source: at(512) },
    ...pages.map((page) => ({
      fileName: ogFileName(page.path),
      type: "image/png",
      source: png(openGraphSvg(page, version), 1200),
    })),
  ];
};

export const brandAssets = ({ pages }: { pages: OgPage[] }): Plugin => {
  let assets: Asset[] | undefined;
  const get = () => {
    assets ??= buildAssets(pages);
    return assets;
  };
  return {
    name: "latticegate-site:brand-assets",
    configureServer(server) {
      server.middlewares.use((request, response, next) => {
        const path = request.url?.split("?")[0];
        const asset = get().find((candidate) => `/${candidate.fileName}` === path);
        if (!asset) return next();
        response.setHeader("Content-Type", asset.type);
        response.setHeader("Cache-Control", "no-cache");
        response.end(asset.source);
      });
    },
    generateBundle() {
      if (this.environment.name !== "client") return;
      for (const asset of get()) this.emitFile({ type: "asset", fileName: asset.fileName, source: asset.source });
    },
  };
};
