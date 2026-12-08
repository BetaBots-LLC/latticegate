import { Html } from "~/components/site/html";
import type { PlaygroundView } from "~/content/playground";

// The playground's text, as HTML that src/content/playground.ts renders
// during prerendering and the route's loader hands over. Static: nothing
// here changes in the browser.

/** The page's title, what it runs and what it sends. */
export const PlaygroundIntro = ({ view }: { view: PlaygroundView }) => (
  <div className="mx-auto max-w-[90rem] px-4 pt-10 pb-12 sm:px-6 lg:px-8 lg:pt-14 lg:pb-16">
    <h1 className="max-w-[20ch] text-[clamp(2.2rem,1.6rem+2.2vw,3.2rem)] leading-[1.06] tracking-[-0.022em]">
      {view.heading}
    </h1>
    <Html as="p" html={view.lede} className="prose mt-6 max-w-[60ch] text-[1.1875rem] leading-[1.55]" />
    <Html
      as="p"
      html={view.privacy}
      className="prose mt-6 max-w-[72ch] text-[0.9375rem] leading-[1.6] text-muted-foreground"
    />
    <p className="playground-no-js mt-6 max-w-[72ch] text-[0.9375rem] font-semibold">{view.noScript}</p>
  </div>
);

/** A step's heading and the sentence that frames it, in the margin column. */
export const StepIntro = ({ step }: { step: PlaygroundView["steps"][number] }) => (
  <>
    <h2
      id={`${step.id}-title`}
      className="text-[clamp(1.7rem,1.35rem+1.1vw,2.2rem)] leading-[1.12] tracking-[-0.015em]"
    >
      {step.title}
    </h2>
    <Html as="p" html={step.html} className="prose mt-4 max-w-[46ch] text-muted-foreground" />
  </>
);

/** How the page works, and where to go next: the part of the page that needs no JavaScript. */
export const PlaygroundSections = ({ view }: { view: PlaygroundView }) => (
  <>
    {view.sections.map((section) => (
      <section
        key={section.id}
        id={section.id}
        aria-labelledby={`${section.id}-title`}
        className="scroll-mt-28 border-t border-border"
      >
        <div className="mx-auto grid max-w-[90rem] gap-x-16 gap-y-8 px-4 py-16 sm:px-6 lg:grid-cols-[17rem_minmax(0,1fr)] lg:px-8 lg:py-20">
          <h2
            id={`${section.id}-title`}
            className="text-[clamp(1.7rem,1.35rem+1.1vw,2.2rem)] leading-[1.12] tracking-[-0.015em]"
          >
            {section.title}
          </h2>
          <Html as="div" html={section.html} className="prose playground-prose min-w-0" />
        </div>
      </section>
    ))}
  </>
);
