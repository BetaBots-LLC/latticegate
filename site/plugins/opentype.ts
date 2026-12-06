// The part of opentype.js 2 (which ships no type declarations) that
// brand-assets.ts uses.

export type PathCommand =
  | { type: "M" | "L"; x: number; y: number }
  | { type: "Q"; x1: number; y1: number; x: number; y: number }
  | { type: "C"; x1: number; y1: number; x2: number; y2: number; x: number; y: number }
  | { type: "Z" };

export type OpenTypeFont = {
  getPath: (text: string, x: number, y: number, fontSize: number) => { commands: PathCommand[] };
  getAdvanceWidth: (text: string, fontSize: number) => number;
};

export type OpenTypeModule = {
  parse: (buffer: ArrayBuffer) => OpenTypeFont;
};
