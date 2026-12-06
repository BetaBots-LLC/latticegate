import { version } from "virtual:docs/nav";
import { primaryNav, REPOSITORY } from "~/site";
import { Mark } from "./mark";
import { MobileNav, type SectionLink } from "./mobile-nav";
import { SiteSearch } from "./site-search";

/** The header every page shares: name, the site's sections, search, the source. */
export const SiteHeader = ({ current, sections }: { current?: string; sections?: SectionLink[] }) => (
  <header className="sticky top-0 z-40 border-b border-border bg-background" data-print-hide="">
    <div className="mx-auto flex h-14 max-w-[90rem] items-center gap-3 px-4 sm:px-6 lg:px-8">
      <MobileNav current={current} sections={sections} />
      <a href="/" className="flex items-center gap-2.5 rounded-md" aria-label="latticegate, home">
        <Mark className="size-6" />
        <span className="text-[1.0625rem] font-semibold tracking-[-0.01em]">latticegate</span>
      </a>
      <a
        href="/docs/project/changelog"
        className="hidden rounded border border-border px-1.5 py-px font-mono text-[0.6875rem] text-muted-foreground transition-colors hover:text-foreground sm:inline"
        aria-label={`Version ${version}: the changelog`}
      >
        {version}
      </a>
      <nav aria-label="Site" className="ml-4 hidden md:block">
        <ul className="flex items-center gap-1">
          {primaryNav.map((item) => (
            <li key={item.href}>
              <a
                href={item.href}
                aria-current={current === item.href ? "page" : undefined}
                className="rounded-md px-2.5 py-1.5 text-[0.9375rem] text-muted-foreground transition-colors hover:text-foreground aria-[current=page]:text-foreground"
              >
                {item.label}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <div className="ml-auto flex items-center gap-2">
        <SiteSearch />
        <a
          href={REPOSITORY}
          className="hidden h-9 items-center rounded-md px-2.5 text-[0.9375rem] text-muted-foreground transition-colors hover:text-foreground sm:inline-flex"
        >
          GitHub
        </a>
      </div>
    </div>
  </header>
);
