import { CopyIcon } from "lucide-react";
import { cn } from "~/lib/utils";

type CopyButtonProps = {
  /** The text to copy; without it, the button copies the code of its figure. */
  text?: string;
  /** What is copied, for the accessible name ("Copy <label>"). */
  label: string;
  className?: string;
};

/**
 * A copy button. It does nothing without JavaScript and stays invisible until
 * src/client.tsx has loaded the one delegated listener that runs every copy
 * button of the site (static and hydrated parts alike).
 */
export const CopyButton = ({ text, label, className }: CopyButtonProps) => (
  <button
    type="button"
    data-copy-button=""
    data-copy={text}
    aria-label={`Copy ${label}`}
    className={cn(
      "inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-border bg-background px-2 font-sans text-[0.8125rem] text-muted-foreground transition-colors hover:border-input hover:text-foreground data-[copied]:text-foreground",
      className,
    )}
  >
    <CopyIcon aria-hidden="true" className="size-3.5" />
    <span data-copy-label="">Copy</span>
  </button>
);
