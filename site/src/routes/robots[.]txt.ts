import { createFileRoute } from "@tanstack/react-router";
import { siteUrl } from "~/site";

// Everyone may crawl everything, AI crawlers and assistants included. Each
// common AI user agent is named with Allow: / so that a reader of this file
// does not have to infer it from the wildcard.
const aiAgents = [
  "GPTBot",
  "ChatGPT-User",
  "OAI-SearchBot",
  "ClaudeBot",
  "Claude-User",
  "Claude-SearchBot",
  "anthropic-ai",
  "PerplexityBot",
  "Perplexity-User",
  "Google-Extended",
  "Applebot-Extended",
  "CCBot",
  "Amazonbot",
  "meta-externalagent",
  "DuckAssistBot",
  "MistralAI-User",
  "cohere-ai",
  "Bytespider",
];

export const robotsTxt = () =>
  [
    "# latticegate.dev: every page may be crawled and indexed.",
    "# AI crawlers and assistants are welcome; for them the site also serves",
    `# ${siteUrl("/llms.txt")} and a Markdown version of every page (add .md to its address).`,
    "",
    "User-agent: *",
    "Allow: /",
    "",
    ...aiAgents.flatMap((agent) => [`User-agent: ${agent}`, "Allow: /", ""]),
    `Sitemap: ${siteUrl("/sitemap.xml")}`,
    "",
  ].join("\n");

export const Route = createFileRoute("/robots.txt")({
  server: {
    handlers: {
      GET: () => new Response(robotsTxt(), { headers: { "Content-Type": "text/plain; charset=utf-8" } }),
    },
  },
});
