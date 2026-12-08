import { Hydrate } from "@tanstack/react-start";
import { never } from "@tanstack/react-start/hydration";
import { ArrowLeftIcon, ArrowRightIcon } from "lucide-react";
import { PageShell } from "~/components/site/page-shell";
import { StackPicker } from "~/components/site/stack-picker";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "~/components/ui/breadcrumb";
import { ScrollArea } from "~/components/ui/scroll-area";
import type { DocMeta } from "~/content/docs-server";
import { DocBody } from "./doc-body";
import { DocsNav } from "./docs-nav";
import { Toc } from "./toc";

const longDate = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  });

/** A documentation page: sidebar, breadcrumb, title, body, previous and next, table of contents. */
export const DocLayout = ({ meta }: { meta: DocMeta }) => (
  <PageShell current={meta.href} markdown={`${meta.href}.md`}>
    <div className="mx-auto grid max-w-[90rem] gap-x-12 px-4 sm:px-6 lg:grid-cols-[15rem_minmax(0,1fr)] lg:px-8 xl:grid-cols-[15rem_minmax(0,1fr)_13rem]">
      <div className="hidden lg:block">
        <ScrollArea className="sticky top-14 h-[calc(100svh-3.5rem)]">
          <nav aria-label="Documentation" className="py-10 pr-4">
            <DocsNav current={meta.href} />
          </nav>
        </ScrollArea>
      </div>

      <article className="min-w-0 py-8 lg:py-12">
        <Breadcrumb>
          <BreadcrumbList className="text-[0.8125rem]">
            <BreadcrumbItem>
              <BreadcrumbLink href="/docs">Documentation</BreadcrumbLink>
            </BreadcrumbItem>
            {meta.slug !== "" ? (
              <>
                <BreadcrumbSeparator />
                <BreadcrumbItem>{meta.group}</BreadcrumbItem>
                <BreadcrumbSeparator />
                <BreadcrumbItem>
                  <BreadcrumbPage>{meta.pageTitle}</BreadcrumbPage>
                </BreadcrumbItem>
              </>
            ) : null}
          </BreadcrumbList>
        </Breadcrumb>

        <h1 className="mt-5 max-w-[24ch] text-[clamp(2rem,1.55rem+1.7vw,2.9rem)] leading-[1.08] tracking-[-0.022em]">
          {meta.pageTitle}
        </h1>
        <p className="mt-4 flex flex-wrap gap-x-4 gap-y-1 text-[0.8125rem] text-muted-foreground">
          <a href={meta.editUrl} className="link">
            Edit this page on GitHub
          </a>
          <span>
            Source:{" "}
            <a href={meta.sourceUrl} className="link font-mono text-[0.75rem]">
              {meta.source}
            </a>
          </span>
          {meta.lastUpdated ? (
            <span>
              Updated <time dateTime={meta.lastUpdated}>{longDate(meta.lastUpdated)}</time>
            </span>
          ) : null}
          <a href={`${meta.href}.md`} className="link">
            Markdown
          </a>
        </p>

        {meta.toc.length > 2 ? (
          <details className="mt-6 rounded-lg border border-border xl:hidden">
            <summary className="cursor-pointer px-4 py-2.5 text-[0.875rem] font-semibold">On this page</summary>
            <nav aria-label="On this page" className="border-t border-border px-4 py-3">
              <Toc entries={meta.toc} />
            </nav>
          </details>
        ) : null}

        {meta.slug === "" || meta.slug === "start" ? (
          <section aria-labelledby="stack-title" className="mt-8 max-w-[72ch] rounded-lg border border-border">
            <h2 id="stack-title" className="border-b border-border px-5 py-3.5 text-[1.0625rem] font-semibold">
              Choose your stack
            </h2>
            <Hydrate when={never()}>
              <StackPicker className="px-5 py-5" />
            </Hydrate>
          </section>
        ) : null}

        <div className="mt-8">
          <Hydrate when={never()}>
            <DocBody slug={meta.slug} />
          </Hydrate>
        </div>

        <nav aria-label="Previous and next" className="mt-16 grid gap-3 border-t border-border pt-6 sm:grid-cols-2">
          {meta.prev ? (
            <a
              href={meta.prev.href}
              className="group flex flex-col gap-1 rounded-lg border border-border px-4 py-3 transition-colors hover:border-input"
            >
              <span className="flex items-center gap-1.5 text-[0.8125rem] text-muted-foreground">
                <ArrowLeftIcon aria-hidden="true" className="size-3.5" /> Previous
              </span>
              <span className="font-semibold group-hover:text-signal">{meta.prev.title}</span>
            </a>
          ) : (
            <span />
          )}
          {meta.next ? (
            <a
              href={meta.next.href}
              className="group flex flex-col items-end gap-1 rounded-lg border border-border px-4 py-3 text-right transition-colors hover:border-input"
            >
              <span className="flex items-center gap-1.5 text-[0.8125rem] text-muted-foreground">
                Next <ArrowRightIcon aria-hidden="true" className="size-3.5" />
              </span>
              <span className="font-semibold group-hover:text-signal">{meta.next.title}</span>
            </a>
          ) : null}
        </nav>
      </article>

      {meta.toc.length > 0 ? (
        <div className="hidden xl:block">
          <nav aria-label="On this page" className="sticky top-14 max-h-[calc(100svh-3.5rem)] overflow-y-auto py-12">
            <p className="mb-3 text-[0.8125rem] font-semibold">On this page</p>
            <Toc entries={meta.toc} />
          </nav>
        </div>
      ) : null}
    </div>
  </PageShell>
);
