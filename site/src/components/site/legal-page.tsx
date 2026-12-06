import type { ReactNode } from "react";
import { PageShell } from "./page-shell";

const longDate = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  });

/** A single column of prose: the legal pages and the contact page. */
export const LegalPage = ({
  title,
  effective,
  lede,
  path,
  children,
}: {
  title: string;
  effective?: string;
  lede: ReactNode;
  path: string;
  children: ReactNode;
}) => (
  <PageShell current={path}>
    <div className="mx-auto max-w-[90rem] px-4 py-14 sm:px-6 lg:px-8 lg:py-20">
      <div className="mx-auto max-w-[44rem]">
        <h1 className="text-[clamp(2.2rem,1.6rem+2.2vw,3.2rem)] leading-[1.06] tracking-[-0.022em]">{title}</h1>
        {effective ? (
          <p className="mt-3 text-[0.875rem] text-muted-foreground">
            Effective <time dateTime={effective}>{longDate(effective)}</time>
          </p>
        ) : null}
        <div className="mt-6 text-[1.1875rem] leading-[1.55] text-muted-foreground">{lede}</div>
        <div className="prose mt-10 max-w-none">{children}</div>
      </div>
    </div>
  </PageShell>
);
