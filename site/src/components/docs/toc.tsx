import { cn } from "~/lib/utils";
import type { TocEntry } from "../../../plugins/docs-content";

/** The page's sections, as plain links. */
export const Toc = ({ entries, className }: { entries: TocEntry[]; className?: string }) => (
  <ul className={cn("flex flex-col gap-1.5 text-[0.8125rem] leading-snug", className)}>
    {entries.map((entry) => (
      <li key={entry.id} className={entry.depth === 3 ? "pl-3" : ""}>
        <a href={`#${entry.id}`} className="text-muted-foreground transition-colors hover:text-foreground">
          {entry.text}
        </a>
      </li>
    ))}
  </ul>
);
