// Syntax highlighting at build time (on the server, during prerendering);
// the browser receives highlighted HTML and no highlighter.

import hljs from "highlight.js/lib/core";
import bash from "highlight.js/lib/languages/bash";
import ini from "highlight.js/lib/languages/ini";
import json from "highlight.js/lib/languages/json";
import rust from "highlight.js/lib/languages/rust";
import shell from "highlight.js/lib/languages/shell";
import typescript from "highlight.js/lib/languages/typescript";
import { repoUrl } from "~/site";

hljs.registerLanguage("typescript", typescript);
hljs.registerLanguage("rust", rust);
hljs.registerLanguage("bash", bash);
hljs.registerLanguage("shell", shell);
hljs.registerLanguage("ini", ini);
hljs.registerLanguage("json", json);

const languages = {
  ts: { hljs: "typescript", label: "TypeScript" },
  rust: { hljs: "rust", label: "Rust" },
  sh: { hljs: "bash", label: "Shell" },
  console: { hljs: "shell", label: "Terminal" },
  toml: { hljs: "ini", label: "TOML" },
  json: { hljs: "json", label: "JSON" },
} as const;

export type Language = keyof typeof languages;

/** A highlighted code sample, with the repository file it comes from. */
export type Code = {
  language: Language;
  label: string;
  text: string;
  html: string;
  file?: { path: string; url: string };
};

export const code = (language: Language, text: string, filePath?: string): Code => {
  const spec = languages[language];
  const trimmed = text.replace(/^\n+|\s+$/g, "");
  return {
    language,
    label: spec.label,
    text: trimmed,
    html: hljs.highlight(trimmed, { language: spec.hljs, ignoreIllegals: true }).value,
    ...(filePath ? { file: { path: filePath, url: repoUrl(filePath) } } : {}),
  };
};
