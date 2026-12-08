import codeFont from "@fontsource-variable/source-code-pro/files/source-code-pro-latin-wght-normal.woff2?url";
import textFont from "@fontsource-variable/source-serif-4/files/source-serif-4-latin-wght-normal.woff2?url";
import { createRootRoute, HeadContent, Outlet, Scripts } from "@tanstack/react-router";
import { createIsomorphicFn } from "@tanstack/react-start";
import type { ReactNode } from "react";
import { colours } from "~/brand/colours";
import { NotFound } from "~/components/site/not-found";
import { TooltipProvider } from "~/components/ui/tooltip";
import { choiceScript } from "~/lib/choice";
import { choiceCss } from "~/lib/choice-css";
import appCss from "~/styles.css?url";

// Shown only when scripting is off: content that the interactive parts
// (tabs, the FAQ) would otherwise keep hidden is laid out in full. The rules
// sit in the base layer because Tailwind hides [hidden] there with
// !important, which an unlayered !important cannot override.
const noScriptCss = `<style>@layer base {
[data-slot="tabs-list"]{display:none!important}
[data-slot="tabs-content"][hidden]{display:block!important}
[data-tab-heading]{position:static!important;width:auto!important;height:auto!important;clip-path:none!important;margin:0 0 .75rem!important;overflow:visible!important;white-space:normal!important}
[data-slot="accordion-content"][hidden]{display:block!important;height:auto!important}
[data-slot="accordion-content"] > div{height:auto!important}
}</style>`;

// The rules that show the tab of a remembered choice (src/lib/choice.ts). The
// browser keeps them from the prerendered HTML and never re-renders the
// shell, so its bundle does not carry them (or the manifest they come from).
const choiceStyles = createIsomorphicFn()
  .server(() => choiceCss)
  .client(() => "");

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { name: "color-scheme", content: "light dark" },
      { name: "author", content: "Beta Bots LLC" },
    ],
    links: [
      { rel: "preload", href: textFont, as: "font", type: "font/woff2", crossOrigin: "anonymous" },
      { rel: "preload", href: codeFont, as: "font", type: "font/woff2", crossOrigin: "anonymous" },
      { rel: "stylesheet", href: appCss },
      { rel: "icon", href: "/favicon.ico", sizes: "32x32" },
      { rel: "icon", href: "/favicon.svg", type: "image/svg+xml" },
      { rel: "apple-touch-icon", href: "/apple-touch-icon.png" },
      { rel: "manifest", href: "/manifest.webmanifest" },
      { rel: "alternate", type: "text/plain", href: "/llms.txt", title: "llms.txt" },
    ],
  }),
  shellComponent: ({ children }: { children: ReactNode }) => (
    // src/client.tsx sets data-enhanced on <html> before hydration.
    <html lang="en" suppressHydrationWarning>
      <head>
        <HeadContent />
        {/* Written here: the head manager keeps one tag per name, and there are two. */}
        <meta name="theme-color" content={colours.light.paper} media="(prefers-color-scheme: light)" />
        <meta name="theme-color" content={colours.dark.paper} media="(prefers-color-scheme: dark)" />
        {/* biome-ignore lint/security/noDangerouslySetInnerHtml: a constant stylesheet; <noscript> content must be raw HTML */}
        <noscript dangerouslySetInnerHTML={{ __html: noScriptCss }} />
        {/* biome-ignore lint/security/noDangerouslySetInnerHtml: built from start.manifest.ts at build time */}
        <style suppressHydrationWarning dangerouslySetInnerHTML={{ __html: choiceStyles() }} />
        {/* Before the body: applies the remembered choices before the first paint (no layout shift). Its hash is in each page's Content-Security-Policy (src/lib/csp.ts). */}
        {/* biome-ignore lint/security/noDangerouslySetInnerHtml: a constant script, src/lib/choice.ts */}
        <script dangerouslySetInnerHTML={{ __html: choiceScript }} />
      </head>
      <body>
        <div className="isolate flex min-h-svh flex-col">
          <a
            href="#main"
            className="sr-only z-50 rounded-md bg-primary px-3 py-2 text-primary-foreground focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
          >
            Skip to content
          </a>
          <TooltipProvider>{children}</TooltipProvider>
        </div>
        <p id="announcer" role="status" aria-live="polite" className="sr-only" />
        <Scripts />
      </body>
    </html>
  ),
  component: Outlet,
  notFoundComponent: NotFound,
});
