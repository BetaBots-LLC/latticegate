import { createServerOnlyFn } from "@tanstack/react-start";
import { ArrowRightIcon } from "lucide-react";
import type { CSSProperties } from "react";
import { ChoicePanel, ChoiceTabs } from "~/components/site/choice-tabs";
import { CodeBlock } from "~/components/site/code-block";
import { CopyButton } from "~/components/site/copy-button";
import { Html } from "~/components/site/html";
import { StackPicker } from "~/components/site/stack-picker";
import { Badge } from "~/components/ui/badge";
import { buttonVariants } from "~/components/ui/button";
import { buildLandingView, type LandingView } from "~/content/landing-view";
import { cn } from "~/lib/utils";
import { REPOSITORY } from "~/site";
import { Frame } from "./frame";

// These sections never hydrate (<Hydrate when={never()}> in routes/index.tsx):
// they read their content on the server only, and the browser keeps the HTML.
let view: LandingView | undefined;
const getView = createServerOnlyFn((): LandingView => {
  view ??= buildLandingView();
  return view;
});

const longDate = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  });

// ----------------------------------------------------------------- hero ---

export const Hero = () => {
  const { hero } = getView();
  return (
    <section
      aria-labelledby="hero-title"
      className="mx-auto max-w-[90rem] px-4 pt-10 pb-12 sm:px-6 lg:px-8 lg:pt-14 lg:pb-16"
    >
      <div className="grid gap-12 lg:grid-cols-[minmax(0,1fr)_23rem] lg:gap-16 xl:grid-cols-[minmax(0,1fr)_25rem]">
        <div className="min-w-0">
          <h1
            id="hero-title"
            className="max-w-[20ch] text-[clamp(2.45rem,1.6rem+3.1vw,4.05rem)] leading-[1.03] tracking-[-0.026em]"
          >
            {hero.heading}
          </h1>
          <Html as="p" html={hero.lede} className="prose mt-6 max-w-[54ch] text-[1.25rem] leading-[1.5]" />
          <Html
            as="p"
            html={hero.spec}
            className="prose mt-3 max-w-[60ch] text-[1rem] leading-[1.6] text-muted-foreground"
          />

          <ul aria-label="Install" className="mt-8 max-w-[42rem] overflow-hidden rounded-lg border border-border">
            {hero.install.map((row) => (
              <li
                key={row.command}
                className="grid grid-cols-[3.25rem_minmax(0,1fr)_auto] items-center gap-2 border-b border-border py-2 pr-2.5 pl-4 last:border-b-0 sm:grid-cols-[4.5rem_minmax(0,1fr)_auto]"
              >
                <span className="font-mono text-[0.75rem] text-muted-foreground">{row.label}</span>
                <code className="overflow-x-auto py-1 font-mono text-[0.875rem] whitespace-nowrap">{row.command}</code>
                <CopyButton text={row.command} label={`the command ${row.command}`} />
              </li>
            ))}
          </ul>
          <Html as="p" html={hero.binaries} className="prose mt-3 text-[0.9375rem] text-muted-foreground" />

          <div className="mt-7 flex flex-wrap items-center gap-3">
            <a href="/docs" className={cn(buttonVariants({ size: "lg" }), "h-11 gap-2 px-5 text-[0.9375rem]")}>
              Read the documentation
              <ArrowRightIcon aria-hidden="true" className="size-4" />
            </a>
            <a
              href={REPOSITORY}
              className={cn(buttonVariants({ variant: "outline", size: "lg" }), "h-11 px-5 text-[0.9375rem]")}
            >
              Source on GitHub
            </a>
          </div>
        </div>

        <aside aria-labelledby="status-title" className="self-start rounded-lg border border-border lg:mt-3">
          <div className="border-b border-border px-5 py-4">
            <h2 id="status-title" className="text-[1.0625rem] font-semibold">
              Status of this release
            </h2>
          </div>
          <dl className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-y-2 px-5 pt-4 text-[0.9375rem]">
            <dt className="text-muted-foreground">Version</dt>
            <dd className="font-mono text-[0.875rem]">{hero.status.version}</dd>
            <dt className="text-muted-foreground">Released</dt>
            <dd>
              <time dateTime={hero.status.released}>{longDate(hero.status.released)}</time>
            </dd>
            <dt className="text-muted-foreground">Licence</dt>
            <dd className="font-mono text-[0.875rem]">{hero.status.license}</dd>
          </dl>
          <div className="px-5 pt-5 pb-5">
            <Badge variant="outline" className="h-auto gap-2 rounded-md px-2 py-1 text-[0.875rem] font-semibold">
              <span aria-hidden="true" className="size-2 rounded-full bg-signal" />
              Experimental and unaudited
            </Badge>
            <Html as="p" html={hero.status.text} className="prose mt-3 text-[0.9375rem] leading-[1.6]" />
            <p className="mt-4 text-[0.9375rem]">
              <a href="/docs/concepts/compliance" className="link font-semibold">
                What would change that
              </a>
            </p>
          </div>
        </aside>
      </div>
    </section>
  );
};

// ---------------------------------------------------------------- stack ---

export const Stack = () => {
  const { stack } = getView();
  return (
    <Frame id="stack" title="Choose your stack" intro={<Html as="p" html={stack.intro} />}>
      <div className="max-w-[56rem] rounded-lg border border-border">
        <StackPicker className="px-5 py-6 sm:px-6" />
      </div>
      <Html as="p" html={stack.newcomers} className="prose mt-5 text-muted-foreground" />
    </Frame>
  );
};

/** The quick start's API step in every framework (src/components/landing/quickstart.tsx). */
export const ProtectTabs = () => {
  const { protectTabs } = getView();
  return (
    <ChoiceTabs group="framework" label="Framework" options={protectTabs.map(({ value, label }) => ({ value, label }))}>
      {protectTabs.map((tab) => (
        <ChoicePanel key={tab.value} value={tab.value}>
          <CodeBlock code={tab.code} />
        </ChoicePanel>
      ))}
    </ChoiceTabs>
  );
};

// -------------------------------------------------------------- why now ---

export const WhyNow = () => {
  const { why } = getView();
  return (
    <Frame id="why-now">
      <div className="prose max-w-[66ch] text-[1.0625rem]">
        {why.paragraphs.map((paragraph) => (
          <Html key={paragraph} as="p" html={paragraph} />
        ))}
      </div>
      <figure className="mt-12" aria-labelledby="timeline-caption">
        <ol className="timeline">
          {why.timeline.map((event, index) => (
            <li
              key={event.label}
              className="timeline-event"
              data-side={index % 2 === 0 ? "above" : "below"}
              data-end={event.position > 0.72 ? "" : undefined}
              data-current={event.current ? "" : undefined}
              style={{ "--at": event.position } as CSSProperties}
            >
              <span className="timeline-dot" aria-hidden="true" />
              <span className="timeline-text">
                <span className="timeline-when">{event.when}</span>
                <span className="timeline-label">{event.label}</span>
              </span>
            </li>
          ))}
        </ol>
        <figcaption id="timeline-caption" className="mt-6 max-w-[66ch] text-[0.875rem] text-muted-foreground">
          <Html html={why.timelineNote} className="prose" />
        </figcaption>
      </figure>
    </Frame>
  );
};

// --------------------------------------------------------- the middle ---

export const WhatYouGet = () => {
  const { pieces } = getView();
  return (
    <Frame id="what-you-get" intro={<Html html={pieces.intro} />}>
      <div className="table-scroll">
        <table className="ledger prose max-w-none">
          <caption className="sr-only">The crates and packages of latticegate</caption>
          <thead>
            <tr>
              <th scope="col" className="w-[38%]">
                Package
              </th>
              <th scope="col">What it does</th>
            </tr>
          </thead>
          <tbody>
            {pieces.rows.map((row) => (
              <tr key={row.name}>
                <Html as="td" html={row.name} className="package-name font-mono text-[0.8125rem]" />
                <Html as="td" html={row.text} />
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Frame>
  );
};

export const HowItIsChecked = () => {
  const { checks } = getView();
  return (
    <Frame
      id="how-it-is-checked"
      title="How it is checked, and what that does not mean"
      intro={<Html html={checks.intro} />}
    >
      <div className="grid gap-10 md:grid-cols-2 md:gap-0">
        <section aria-labelledby="checked-title" className="md:pr-10">
          <h3 id="checked-title" className="border-b border-foreground pb-2 text-[1.1875rem]">
            Checked
          </h3>
          <ul className="prose mt-2 max-w-none">
            {checks.done.map((item) => (
              <Html key={item} as="li" html={item} className="list-none border-b border-border py-4 [margin-top:0]" />
            ))}
          </ul>
        </section>
        <section aria-labelledby="not-done-title" className="md:border-l md:border-border md:pl-10">
          <h3 id="not-done-title" className="border-b border-foreground pb-2 text-[1.1875rem]">
            Not done yet
          </h3>
          <ul className="prose mt-2 max-w-none">
            {checks.notDone.map((item) => (
              <li key={item.statement} className="list-none border-b border-border py-4 [margin-top:0]">
                <p className="grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-4">
                  <Html html={item.statement} className="font-semibold" />
                  <span className="font-mono text-[0.8125rem] text-muted-foreground">{item.answer}</span>
                </p>
                {item.detail ? <Html as="p" html={item.detail} className="mt-1" /> : null}
                {item.next ? (
                  <p className="mt-1 text-muted-foreground">
                    <span className="text-foreground">What would change it:</span> <Html html={item.next} />
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        </section>
      </div>
      <Html as="p" html={checks.closing} className="prose mt-8 max-w-[66ch]" />
    </Frame>
  );
};

export const ForAssistants = () => {
  const { assistants } = getView();
  return (
    <Frame
      id="ai-assistants"
      title="Built for AI coding assistants"
      intro={<Html html={assistants.intro} className="prose" />}
    >
      <div className="table-scroll">
        <table className="ledger prose max-w-none">
          <caption className="sr-only">Entry points for AI assistants</caption>
          <thead>
            <tr>
              <th scope="col">Entry point</th>
              <th scope="col">What it is</th>
              <th scope="col" className="hidden lg:table-cell">
                Best for
              </th>
            </tr>
          </thead>
          <tbody>
            {assistants.rows.map((row) => (
              <tr key={row.entry}>
                <Html as="td" html={row.entry} className="min-w-[10rem] font-semibold" />
                <Html as="td" html={row.what} />
                <Html as="td" html={row.best} className="hidden text-muted-foreground lg:table-cell" />
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <h3 className="mt-10 text-[1.1875rem]">Add the MCP server to Claude Code</h3>
      <CodeBlock code={assistants.mcp} className="mt-3 max-w-[48rem]" />
    </Frame>
  );
};

export const BeforeYouAdopt = () => {
  const { adopt } = getView();
  return (
    <Frame id="before-you-adopt" title="Things to know before you adopt it">
      <div className="flex flex-col gap-14">
        <section aria-labelledby="tokens-title">
          <h3 id="tokens-title" className="text-[1.1875rem]">
            Post-quantum tokens are big
          </h3>
          <Html as="p" html={adopt.size} className="prose mt-3 max-w-[66ch]" />
          <CodeBlock code={adopt.doctor} caption="real output, from the command-line guide" className="mt-6" />
          <Html
            as="p"
            html={adopt.doctorNote}
            className="prose mt-3 max-w-[66ch] text-[0.9375rem] text-muted-foreground"
          />
        </section>
        <div className="grid gap-12 md:grid-cols-2">
          <section aria-labelledby="classical-title">
            <h3 id="classical-title" className="text-[1.1875rem]">
              What stays classical
            </h3>
            <Html as="p" html={adopt.classicalIntro} className="prose mt-3" />
            <ul className="prose mt-3">
              {adopt.classical.map((item) => (
                <Html key={item} as="li" html={item} />
              ))}
            </ul>
          </section>
          <section aria-labelledby="timing-title">
            <h3 id="timing-title" className="text-[1.1875rem]">
              WebAssembly and timing
            </h3>
            <Html as="p" html={adopt.timing} className="prose mt-3" />
          </section>
        </div>
      </div>
    </Frame>
  );
};

export const Roadmap = () => {
  const { roadmap } = getView();
  return (
    <Frame id="roadmap" intro={<Html html={roadmap.intro} className="prose" />}>
      <ol className="max-w-[46rem] border-t border-border">
        {roadmap.items.map((item, index) => (
          <li key={item.href} className="flex items-baseline gap-4 border-b border-border py-3.5">
            <span className="w-6 shrink-0 font-mono text-[0.8125rem] text-muted-foreground">{index + 1}</span>
            <a href={item.href} className="link flex-1">
              {item.title}
            </a>
            {item.current ? (
              <Badge variant="outline" className="gap-1.5 rounded-md">
                <span aria-hidden="true" className="size-1.5 rounded-full bg-signal" />
                This release
              </Badge>
            ) : null}
          </li>
        ))}
      </ol>
      <p className="mt-6">
        <a href="/docs/project/roadmap" className="link">
          The full roadmap, with the reasoning behind its order
        </a>
      </p>
    </Frame>
  );
};

export const Contributing = () => {
  const { contributing } = getView();
  return (
    <Frame id="contributing" title="How to contribute" intro={<Html html={contributing.intro} className="prose" />}>
      <ul className="prose max-w-[66ch]">
        {contributing.items.map((item) => (
          <Html key={item} as="li" html={item} />
        ))}
      </ul>
    </Frame>
  );
};

export const TourDetails = () => {
  const { quickstartTour } = getView();
  return (
    <details className="group mt-10 rounded-lg border border-border">
      <summary className="cursor-pointer list-none px-4 py-3 text-[0.9375rem] font-semibold marker:hidden">
        <span className="link">Just tokens, without HTTP: the whole tour as one program</span>
      </summary>
      <div className="border-t border-border p-3">
        <CodeBlock code={quickstartTour} />
      </div>
    </details>
  );
};
