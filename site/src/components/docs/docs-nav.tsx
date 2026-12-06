import { nav } from "virtual:docs/nav";
import { cn } from "~/lib/utils";

/**
 * The documentation's table of contents: plain links, grouped as in
 * docs.manifest.ts, with the current page marked. Used by the sidebar and by
 * the navigation sheet on small screens.
 */
export const DocsNav = ({ current, className }: { current?: string; className?: string }) => (
  <div className={cn("flex flex-col gap-7", className)}>
    {nav.map((group) => {
      const headingId = `docs-nav-${group.title.toLowerCase().replace(/\W+/g, "-")}`;
      return (
        <div key={group.title}>
          <p id={headingId} className="mb-2 text-[0.8125rem] font-semibold text-foreground">
            {group.title}
          </p>
          <ul aria-labelledby={headingId} className="flex flex-col">
            {group.entries.map((entry, index) => {
              const startsSection = entry.section && entry.section !== group.entries[index - 1]?.section;
              const isCurrent = entry.href === current;
              return (
                <li key={entry.href}>
                  {startsSection ? (
                    <p className="mt-3 mb-1 text-[0.75rem] text-muted-foreground">{entry.section}</p>
                  ) : null}
                  <a
                    href={entry.href}
                    aria-current={isCurrent ? "page" : undefined}
                    className={cn(
                      "block rounded-md px-2 py-1 -mx-2 text-[0.875rem] leading-snug text-muted-foreground transition-colors hover:bg-accent hover:text-foreground",
                      entry.section ? "pl-4" : "",
                      isCurrent && "bg-accent font-semibold text-foreground",
                    )}
                  >
                    {entry.title}
                  </a>
                </li>
              );
            })}
          </ul>
        </div>
      );
    })}
  </div>
);
