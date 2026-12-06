// sRGB equivalents of the OKLCH tokens in src/styles.css, for the places that
// cannot take OKLCH: the raster images (resvg), the web manifest and the
// theme-color meta tags. Keep the two in step.

export const colours = {
  light: {
    paper: "#f9fafc", // oklch(0.985 0.003 255)
    sunk: "#f0f3f6", // oklch(0.962 0.006 255)
    ink: "#191e29", // oklch(0.235 0.022 265)
    muted: "#555b66", // oklch(0.47 0.02 262)
    rule: "#d6d9de", // oklch(0.885 0.008 260)
    accent: "#2655bc", // oklch(0.48 0.17 263)
  },
  dark: {
    paper: "#101319", // oklch(0.185 0.014 265)
    ink: "#e7eaed", // oklch(0.935 0.006 255)
    accent: "#96bbfe", // oklch(0.79 0.105 262)
  },
} as const;
