// The mark: nine points of a two-dimensional lattice, spanned by the basis
// b1 = (9, 0) and b2 = (4, -8) from the origin (3, 24) in a 32-unit square.
// The origin is drawn in the accent colour. Used inline in the page header
// and, by plugins/brand-assets.ts, for the favicons and the Open Graph image.

export type Point = { x: number; y: number };

export const MARK_VIEWBOX = 32;
export const MARK_RADIUS = 2.4;

const origin: Point = { x: 3, y: 24 };
const b1: Point = { x: 9, y: 0 };
const b2: Point = { x: 4, y: -8 };

/** Lattice point origin + i·b1 + j·b2. */
export const latticePoint = (i: number, j: number, o: Point = origin, u: Point = b1, v: Point = b2): Point => ({
  x: o.x + i * u.x + j * v.x,
  y: o.y + i * u.y + j * v.y,
});

/** The mark's nine points; the first is the origin. */
export const markPoints: Point[] = [0, 1, 2].flatMap((j) => [0, 1, 2].map((i) => latticePoint(i, j)));

type MarkColours = { dot: string; accent: string; background?: string };

/**
 * The mark as a standalone SVG document. With a background it is a rounded
 * square with the lattice inset, which reads on light and dark browser tabs.
 */
export const markSvg = ({ dot, accent, background }: MarkColours, size = MARK_VIEWBOX): string => {
  const inset = background ? 0.68 : 1;
  const offset = (MARK_VIEWBOX * (1 - inset)) / 2;
  const circles = markPoints
    .map((p, index) => {
      const x = (offset + p.x * inset).toFixed(2);
      const y = (offset + p.y * inset).toFixed(2);
      const r = (MARK_RADIUS * (background ? 0.8 : 1)).toFixed(2);
      return `<circle cx="${x}" cy="${y}" r="${r}" fill="${index === 0 ? accent : dot}"/>`;
    })
    .join("");
  const square = background ? `<rect width="32" height="32" rx="7" fill="${background}"/>` : "";
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 32 32">${square}${circles}</svg>`;
};
