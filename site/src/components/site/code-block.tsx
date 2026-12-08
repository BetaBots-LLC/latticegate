import type { Code } from "~/content/highlight";
import { cn } from "~/lib/utils";
import { CopyButton } from "./copy-button";

type CodeBlockProps = { code: Code; className?: string; caption?: string };

/** A highlighted listing with its language, its source file and a copy button. */
export const CodeBlock = ({ code, className, caption }: CodeBlockProps) => (
  <figure
    className={cn("code-block min-w-0 overflow-hidden rounded-lg border border-border bg-muted/60", className)}
    data-source={code.file?.path}
  >
    <figcaption className="flex min-h-10 items-center justify-between gap-3 border-b border-border px-3.5 py-1.5 text-[0.8125rem] text-muted-foreground">
      <span className="flex min-w-0 items-baseline gap-2">
        <span className="font-mono text-[0.75rem] tracking-wide text-foreground">{code.label}</span>
        {code.file ? (
          <a href={code.file.url} className="link truncate font-mono text-[0.75rem]">
            {code.file.path}
          </a>
        ) : null}
        {caption ? <span className="truncate">{caption}</span> : null}
      </span>
      <CopyButton
        label={code.file ? (code.file.path.split("/").at(-1) ?? code.label) : `the ${code.label.toLowerCase()} code`}
      />
    </figcaption>
    {/* biome-ignore lint/a11y/noNoninteractiveTabindex: a region that scrolls sideways must be reachable from the keyboard (WCAG 2.1.1) */}
    <pre tabIndex={0} className="overflow-x-auto p-4 text-[0.8125rem] leading-[1.65]">
      {/* biome-ignore lint/security/noDangerouslySetInnerHtml: highlighted at build time from the repository's own files */}
      <code className={`hljs language-${code.language}`} dangerouslySetInnerHTML={{ __html: code.html }} />
    </pre>
  </figure>
);
