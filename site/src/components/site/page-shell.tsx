import type { ReactNode } from "react";
import type { SectionLink } from "./mobile-nav";
import { SiteFooter } from "./site-footer";
import { SiteHeader } from "./site-header";

type PageShellProps = {
  children: ReactNode;
  /** The path of the current page, to mark it in the navigation. */
  current?: string;
  /** This page's sections, offered in the menu on small screens. */
  sections?: readonly SectionLink[];
  /** This page's Markdown twin, linked from the footer. */
  markdown?: string;
};

/** The header, the page's one <main>, and the footer. */
export const PageShell = ({ children, current, sections, markdown }: PageShellProps) => (
  <>
    <SiteHeader current={current} sections={sections ? [...sections] : undefined} />
    <main id="main" tabIndex={-1} className="flex-1 outline-none">
      {children}
    </main>
    <SiteFooter markdown={markdown} />
  </>
);
