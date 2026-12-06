import { InfoIcon, LightbulbIcon, OctagonAlertIcon, TriangleAlertIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Alert, AlertDescription, AlertTitle } from "~/components/ui/alert";
import { cn } from "~/lib/utils";

const kinds = {
  note: { label: "Note", Icon: InfoIcon },
  info: { label: "Info", Icon: InfoIcon },
  tip: { label: "Tip", Icon: LightbulbIcon },
  important: { label: "Important", Icon: InfoIcon },
  warning: { label: "Warning", Icon: TriangleAlertIcon },
  caution: { label: "Caution", Icon: TriangleAlertIcon },
  danger: { label: "Danger", Icon: OctagonAlertIcon },
} as const;

type CalloutProps = { kind?: string; title?: string; children?: ReactNode };

/**
 * The repository's Obsidian-style callouts (`> [!warning] Title`), as
 * alerts. They are notes in the text, not live announcements, so the role
 * is "note".
 */
export const Callout = ({ kind = "note", title, children }: CalloutProps) => {
  const spec = kinds[kind as keyof typeof kinds] ?? kinds.note;
  const strong = kind === "warning" || kind === "caution" || kind === "danger";
  return (
    <Alert
      role="note"
      data-callout={kind}
      className={cn(
        "my-6 gap-y-1 border-border px-5 py-4 text-base",
        strong ? "border-foreground/70 bg-muted/50" : "bg-transparent",
      )}
    >
      <spec.Icon
        aria-hidden="true"
        className={cn("size-[1.05rem]!", strong ? "text-signal" : "text-muted-foreground")}
      />
      <AlertTitle className="font-semibold text-foreground">{title || spec.label}</AlertTitle>
      <AlertDescription className="prose text-base text-foreground [&>*+*]:mt-3">{children}</AlertDescription>
    </Alert>
  );
};
