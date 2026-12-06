// Vercel's `source` patterns (path-to-regexp syntax) as regular expressions,
// for the subset vercel.json uses: literal text, `(...)` groups holding raw
// regular expressions, `:name*` parameters and backslash escapes.

const SPECIAL = /[.*+?^${}()|[\]\\/]/;

export const sourceToRegExp = (source: string): RegExp => {
  let out = "";
  for (let i = 0; i < source.length; i++) {
    const char = source[i] ?? "";
    if (char === "\\") {
      const next = source[i + 1] ?? "";
      out += SPECIAL.test(next) ? `\\${next}` : next;
      i++;
    } else if (char === "(") {
      let depth = 1;
      let j = i + 1;
      while (j < source.length && depth > 0) {
        if (source[j] === "\\") j++;
        else if (source[j] === "(") depth++;
        else if (source[j] === ")") depth--;
        j++;
      }
      out += source.slice(i, j);
      i = j - 1;
    } else if (char === ":") {
      const match = /^:(\w+)([*+?]?)/.exec(source.slice(i));
      const name = match?.[1] ?? "";
      const modifier = match?.[2] ?? "";
      // `/:path*` matches nothing or any number of segments.
      if (modifier === "*" && out.endsWith("\\/")) out = `${out.slice(0, -2)}(?:/.*)?`;
      else out += modifier === "*" || modifier === "+" ? "(.*)" : "([^/]+)";
      i += name.length + modifier.length;
    } else {
      out += SPECIAL.test(char) ? `\\${char}` : char;
    }
  }
  return new RegExp(`^${out}$`);
};
