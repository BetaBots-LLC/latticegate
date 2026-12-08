import { CheckIcon, CircleAlertIcon, CircleCheckIcon, CircleXIcon, XIcon } from "lucide-react";
import type { ReactNode } from "react";
import type { LimitRow } from "~/lib/playground/budget";
import type { PackageError } from "~/lib/playground/engine";
import { cn } from "~/lib/utils";

// The look of the site's text fields (src/components/ui/input.tsx and
// textarea.tsx) on native elements: the playground's own chunk then carries
// no part of Base UI, and no other page's code changes because of it.
const FIELD =
  "w-full min-w-0 rounded-md border border-input bg-transparent px-2.5 text-base shadow-xs transition-[color,box-shadow] outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 md:text-sm dark:bg-input/30 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40";
export const inputClass = (className?: string) => cn(FIELD, "h-9 py-1", className);
export const textareaClass = (className?: string) => cn(FIELD, "flex field-sizing-content min-h-16 py-2", className);

export const bytes = (count: number) => `${count.toLocaleString("en-GB")} byte${count === 1 ? "" : "s"}`;

/** One step of the tools: the server-rendered heading in the margin column, the controls beside it. */
export const Step = ({ id, intro, children }: { id: string; intro: ReactNode; children: ReactNode }) => (
  <section id={id} aria-labelledby={`${id}-title`} className="scroll-mt-28 border-t border-border">
    <div className="mx-auto grid max-w-[90rem] gap-x-16 gap-y-8 px-4 py-16 sm:px-6 lg:grid-cols-[17rem_minmax(0,1fr)] lg:px-8 lg:py-20">
      <header className="lg:sticky lg:top-32 lg:self-start">{intro}</header>
      <div className="playground-needs-js min-w-0">{children}</div>
    </div>
  </section>
);

/** A field's label and the text that explains it. */
export const FieldLabel = ({ htmlFor, children }: { htmlFor: string; children: ReactNode }) => (
  <label htmlFor={htmlFor} className="mb-2 block text-[0.9375rem] font-semibold">
    {children}
  </label>
);

export const Hint = ({ id, children, className }: { id?: string; children: ReactNode; className?: string }) => (
  <p id={id} className={cn("mt-2 max-w-[66ch] text-[0.875rem] leading-[1.55] text-muted-foreground", className)}>
    {children}
  </p>
);

/** A message the page gives about what was pasted: a refusal, or what to paste instead. */
export const Problem = ({ id, children }: { id?: string; children: ReactNode }) => {
  // A refusal leads with the word, so that it reads as one at a glance.
  const lead = typeof children === "string" ? /^(Refused:)\s/.exec(children)?.[1] : undefined;
  return (
    <p id={id} className="playground-problem">
      <CircleAlertIcon aria-hidden="true" className="playground-icon" />
      {lead && typeof children === "string" ? (
        <span>
          <strong className="font-semibold">{lead}</strong>
          {children.slice(lead.length)}
        </span>
      ) : (
        <span>{children}</span>
      )}
    </p>
  );
};

/** A JSON value, as the token carries it. */
export const JsonBlock = ({ label, value, state }: { label: string; value: unknown; state: string }) => (
  <figure className="playground-json min-w-0">
    <figcaption>
      <span className="font-semibold text-foreground">{label}</span>
      <span>{state}</span>
    </figcaption>
    {/* biome-ignore lint/a11y/noNoninteractiveTabindex: a region that may scroll must be reachable from the keyboard (WCAG 2.1.1) */}
    <pre tabIndex={0}>
      <code>{JSON.stringify(value, null, 2)}</code>
    </pre>
  </figure>
);

/** The verdict of a check, in words and with an icon: never colour alone. */
export const Verdict = ({ ok, title, children }: { ok: boolean | "pending"; title: string; children?: ReactNode }) => (
  <div className="playground-verdict" data-verdict={ok === "pending" ? "pending" : ok ? "ok" : "no"}>
    {ok === true ? (
      <CircleCheckIcon aria-hidden="true" className="playground-icon" />
    ) : ok === false ? (
      <CircleXIcon aria-hidden="true" className="playground-icon" />
    ) : null}
    <div className="min-w-0">
      <p className="font-semibold">{title}</p>
      {children}
    </div>
  </div>
);

/** A failure of the package: its code, its message and where the code is explained. */
export const PackageFailure = ({ error }: { error: PackageError }) => (
  <>
    <p className="mt-1">
      <code className="inline-code">{error.code}</code>{" "}
      <span className="text-muted-foreground">(kind {error.kind})</span>
    </p>
    <p className="playground-message mt-2">{error.message}</p>
    <p className="mt-2">
      <a className="link" href={`/docs/reference/errors#${error.code.toLowerCase()}`}>
        What {error.code} means and what to change
      </a>
    </p>
  </>
);

const GROUPS = [
  { carriedIn: "cookie", title: "As a cookie named session, with Path, Secure, HttpOnly and SameSite" },
  { carriedIn: "header", title: "In the Authorization header, as a bearer token" },
] as const;

/**
 * Every documented limit, with this token's size against it, as a cookie and
 * as a header. On narrow screens CSS lays each row out as a small block; the
 * explicit roles keep it a table for assistive technology when it does.
 */
export const LimitsTable = ({ rows }: { rows: LimitRow[] }) => (
  // biome-ignore lint/a11y/noNoninteractiveTabindex: a table that scrolls sideways must be reachable from the keyboard (WCAG 2.1.1)
  <div className="table-scroll" tabIndex={0}>
    {/* biome-ignore-start lint/a11y/noRedundantRoles: the roles survive the narrow-screen layout, which changes display */}
    <table role="table" className="ledger playground-limits">
      <caption className="sr-only">This token against the documented limits of browsers, servers and proxies</caption>
      <thead role="rowgroup">
        <tr role="row">
          <th role="columnheader" scope="col">
            Limit
          </th>
          <th role="columnheader" scope="col" className="text-right">
            Allows
          </th>
          <th role="columnheader" scope="col" className="text-right">
            Needs
          </th>
          <th role="columnheader" scope="col">
            Result
          </th>
        </tr>
      </thead>
      {GROUPS.map((group) => (
        <tbody role="rowgroup" key={group.carriedIn}>
          <tr role="row">
            <th scope="rowgroup" colSpan={4} className="playground-group">
              {group.title}
            </th>
          </tr>
          {rows
            .filter((row) => row.carriedIn === group.carriedIn)
            .map((row) => {
              const over = row.measured - row.limit;
              return (
                <tr role="row" key={row.id} data-over={over > 0 ? "" : undefined}>
                  <td role="cell">{row.url ? <a href={row.url}>{row.component}</a> : row.component}</td>
                  <td role="cell" data-label="Allows" className="text-right font-mono">
                    {row.limit.toLocaleString("en-GB")}
                  </td>
                  <td role="cell" data-label="Needs" className="text-right font-mono">
                    {row.measured.toLocaleString("en-GB")}
                  </td>
                  <td role="cell">
                    <span className="playground-result">
                      {over > 0 ? (
                        <>
                          <XIcon aria-hidden="true" className="playground-icon" />
                          {row.severity === "error"
                            ? `Too large by ${bytes(over)}`
                            : `Over by ${bytes(over)}: slower, not refused`}
                        </>
                      ) : (
                        <>
                          <CheckIcon aria-hidden="true" className="playground-icon" />
                          Fits
                        </>
                      )}
                    </span>
                  </td>
                </tr>
              );
            })}
        </tbody>
      ))}
    </table>
    {/* biome-ignore-end lint/a11y/noRedundantRoles: see above */}
  </div>
);
