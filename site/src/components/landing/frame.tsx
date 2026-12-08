import type { ReactNode } from "react";
import { cn } from "~/lib/utils";

export const landingSections = [
  { id: "stack", label: "Your stack" },
  { id: "why-now", label: "Why now" },
  { id: "quickstart", label: "Quickstart" },
  { id: "what-you-get", label: "What you get" },
  { id: "how-it-is-checked", label: "How it is checked" },
  { id: "ai-assistants", label: "AI assistants" },
  { id: "before-you-adopt", label: "Before you adopt" },
  { id: "roadmap", label: "Roadmap" },
  { id: "contributing", label: "Contributing" },
  { id: "faq", label: "FAQ" },
] as const;

export type LandingSectionId = (typeof landingSections)[number]["id"];

const titleOf = (id: LandingSectionId) => landingSections.find((section) => section.id === id)?.label ?? id;

type FrameProps = {
  id: LandingSectionId;
  /** The heading, when it says more than the navigation label. */
  title?: string;
  intro?: ReactNode;
  children: ReactNode;
  className?: string;
};

/**
 * A section of the landing page, set like a technical report: the heading
 * and its framing sentence in a margin column, the substance beside it.
 */
export const Frame = ({ id, title, intro, children, className }: FrameProps) => (
  <section id={id} aria-labelledby={`${id}-title`} className={cn("scroll-mt-28 border-t border-border", className)}>
    <div className="mx-auto grid max-w-[90rem] gap-x-16 gap-y-8 px-4 py-16 sm:px-6 lg:grid-cols-[17rem_minmax(0,1fr)] lg:px-8 lg:py-24">
      <header className="lg:sticky lg:top-32 lg:self-start">
        <h2 id={`${id}-title`} className="text-[clamp(1.7rem,1.35rem+1.1vw,2.2rem)] leading-[1.12] tracking-[-0.015em]">
          {title ?? titleOf(id)}
        </h2>
        {intro ? <div className="mt-4 max-w-[46ch] text-muted-foreground">{intro}</div> : null}
      </header>
      <div className="min-w-0">{children}</div>
    </div>
  </section>
);
