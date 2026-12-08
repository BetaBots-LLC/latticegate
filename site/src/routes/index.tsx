import { createFileRoute } from "@tanstack/react-router";
import { createServerOnlyFn, Hydrate } from "@tanstack/react-start";
import { never } from "@tanstack/react-start/hydration";
import { Faq } from "~/components/landing/faq";
import { landingSections } from "~/components/landing/frame";
import { Quickstart } from "~/components/landing/quickstart";
import {
  BeforeYouAdopt,
  Contributing,
  ForAssistants,
  Hero,
  HowItIsChecked,
  Roadmap,
  Stack,
  TourDetails,
  WhatYouGet,
  WhyNow,
} from "~/components/landing/static-sections";
import { PageShell } from "~/components/site/page-shell";
import { buildLandingIslands } from "~/content/landing-view";
import { faqLd, organisationLd, pageHead, softwareLd, websiteLd } from "~/lib/seo";
import { landingPage } from "~/meta/pages";

// Only what the interactive parts need travels to the browser, in the
// hydration data. The loader runs during prerendering only: every page is a
// separate document, so the browser never runs it (and never needs an RPC
// client for it).
const getIslands = createServerOnlyFn(() => buildLandingIslands());

export const Route = createFileRoute("/")({
  loader: () => getIslands(),
  staleTime: Number.POSITIVE_INFINITY,
  head: ({ loaderData }) =>
    pageHead({
      title: landingPage.title,
      description: landingPage.description,
      path: "/",
      markdown: "/index.md",
      imageAlt: "latticegate: post-quantum authentication you can adopt in an afternoon. Experimental and unaudited.",
      jsonLd: loaderData
        ? [
            websiteLd(landingPage.description),
            organisationLd(),
            softwareLd({
              description: landingPage.description,
              version: loaderData.head.version,
              datePublished: loaderData.head.released,
              runtimes: loaderData.head.runtimes,
            }),
            faqLd(loaderData.head.faq),
          ]
        : [],
    }),
  component: Landing,
});

function Landing() {
  const { quickstart, faq } = Route.useLoaderData();
  return (
    <PageShell current="/" sections={landingSections} markdown="/index.md">
      <Hydrate when={never()}>
        <Hero />
      </Hydrate>
      <nav aria-label="On this page" className="z-30 border-y border-border bg-background md:sticky md:top-14">
        <ul className="mx-auto flex max-w-[90rem] gap-1 overflow-x-auto px-2 py-1.5 sm:px-4 lg:px-6">
          {landingSections.map((section) => (
            <li key={section.id} className="shrink-0">
              <a
                href={`#${section.id}`}
                className="block rounded-md px-2.5 py-1.5 text-[0.875rem] whitespace-nowrap text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
              >
                {section.label}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <Hydrate when={never()}>
        <Stack />
        <WhyNow />
      </Hydrate>
      <Quickstart data={quickstart}>
        <Hydrate when={never()}>
          <TourDetails />
        </Hydrate>
      </Quickstart>
      <Hydrate when={never()}>
        <WhatYouGet />
        <HowItIsChecked />
        <ForAssistants />
        <BeforeYouAdopt />
        <Roadmap />
        <Contributing />
      </Hydrate>
      <Faq items={faq} />
    </PageShell>
  );
}
