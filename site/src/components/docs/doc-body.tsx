import { pages } from "virtual:docs/pages";
import { createServerOnlyFn } from "@tanstack/react-start";
import type { Element, Root } from "hast";
import { type Components, toJsxRuntime } from "hast-util-to-jsx-runtime";
import type { ComponentProps, ReactNode } from "react";
import { Fragment, jsx, jsxs } from "react/jsx-runtime";
import { type ChoiceOption, ChoicePanel, ChoiceTabs } from "~/components/site/choice-tabs";
import { CopyButton } from "~/components/site/copy-button";
import type { ChoiceGroup } from "~/lib/choice";
import { repoUrl } from "~/site";
import { Callout } from "./callout";

// Rendered on the server only, inside <Hydrate when={never()}>: the browser
// keeps the HTML and never receives the documents or this renderer.
const getTree = createServerOnlyFn((slug: string): Root | undefined => pages.find((page) => page.slug === slug)?.tree);

const languageNames: Record<string, string> = {
  ts: "TypeScript",
  typescript: "TypeScript",
  tsx: "TypeScript",
  js: "JavaScript",
  javascript: "JavaScript",
  rust: "Rust",
  rs: "Rust",
  sh: "Shell",
  bash: "Shell",
  shell: "Shell",
  console: "Terminal",
  toml: "TOML",
  json: "JSON",
  yaml: "YAML",
  mermaid: "Mermaid diagram source",
  text: "Text",
  diff: "Diff",
  http: "HTTP",
  html: "HTML",
  markdown: "Markdown",
  md: "Markdown",
  go: "Go",
  python: "Python",
  py: "Python",
};

type PreProps = ComponentProps<"pre"> & {
  "data-language"?: string;
  /** The file the block is (a tested file), or the README section a command is copied from. */
  "data-source"?: string;
  "data-source-kind"?: string;
  node?: Element;
};

const Pre = ({ children, node: _node, ...props }: PreProps) => {
  const language = (props["data-language"] ?? "text").replace(/,.*$/, "");
  const label = languageNames[language] ?? language.toUpperCase();
  const source = props["data-source"];
  const file = source?.split("#")[0];
  return (
    <figure
      className="code-block my-6 min-w-0 overflow-hidden rounded-lg border border-border bg-muted/60"
      data-source={source}
      data-source-kind={props["data-source-kind"]}
    >
      <figcaption className="flex min-h-10 items-center justify-between gap-3 border-b border-border px-3.5 py-1.5 text-[0.8125rem] text-muted-foreground">
        <span className="flex min-w-0 items-baseline gap-2">
          <span className="font-mono text-[0.75rem] tracking-wide text-foreground">{label}</span>
          {source && file ? (
            <a href={repoUrl(source)} className="link truncate font-mono text-[0.75rem]">
              {file}
            </a>
          ) : null}
        </span>
        <CopyButton label={file ? `${file.split("/").at(-1)}` : `the ${label} code`} />
      </figcaption>
      {/* biome-ignore lint/a11y/noNoninteractiveTabindex: a region that scrolls sideways must be reachable from the keyboard (WCAG 2.1.1) */}
      <pre tabIndex={0} className="overflow-x-auto p-4 text-[0.8125rem] leading-[1.65]">
        {children}
      </pre>
    </figure>
  );
};

const anchored =
  (Tag: "h2" | "h3" | "h4") =>
  ({ id, children, ...props }: { id?: string; children?: ReactNode; "data-choice-heading"?: string }) => {
    // The heading of a tab panel names it for readers without JavaScript; the tab names it otherwise.
    const choice = props["data-choice-heading"] === undefined ? {} : { "data-choice-heading": "" };
    return id ? (
      <Tag id={id} {...choice}>
        <a href={`#${id}`}>{children}</a>
      </Tag>
    ) : (
      <Tag {...choice}>{children}</Tag>
    );
  };

const tabLabels: Record<ChoiceGroup, string> = { framework: "Framework", idp: "Identity provider" };

const components = {
  h2: anchored("h2"),
  h3: anchored("h3"),
  h4: anchored("h4"),
  pre: Pre,
  table: ({ children, node: _node, ...props }: ComponentProps<"table"> & { node?: Element }) => (
    // biome-ignore lint/a11y/noNoninteractiveTabindex: a table that scrolls sideways must be reachable from the keyboard (WCAG 2.1.1)
    <div className="table-scroll" tabIndex={0}>
      <table {...props}>{children}</table>
    </div>
  ),
  callout: ({ kind, title, children }: { kind?: string; title?: string; children?: ReactNode }) => (
    <Callout kind={kind} title={title}>
      {children}
    </Callout>
  ),
  "choice-tabs": ({
    group,
    nojs,
    options,
    children,
  }: {
    group: ChoiceGroup;
    nojs?: "first" | "all";
    options: string;
    children?: ReactNode;
  }) => (
    <ChoiceTabs
      group={group}
      nojs={nojs}
      options={JSON.parse(options) as ChoiceOption[]}
      label={tabLabels[group]}
      className="my-6"
    >
      {children}
    </ChoiceTabs>
  ),
  "choice-panel": ({ value, anchor, children }: { value: string; anchor?: string; children?: ReactNode }) => (
    <ChoicePanel value={value} anchor={anchor}>
      {children}
    </ChoicePanel>
  ),
} as unknown as Components;

/** The body of one documentation page, from its build-time syntax tree. */
export const DocBody = ({ slug }: { slug: string }) => {
  const tree = getTree(slug);
  if (!tree) return null;
  return (
    <div className="prose doc-body">{toJsxRuntime(tree, { Fragment, jsx, jsxs, components, passNode: true })}</div>
  );
};
