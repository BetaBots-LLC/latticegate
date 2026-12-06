import { buttonVariants } from "~/components/ui/button";
import { cn } from "~/lib/utils";
import { PageShell } from "./page-shell";

/** The page for an address that does not exist (served as /404.html; never indexed). */
export const NotFound = () => (
  <PageShell>
    <div className="mx-auto max-w-[90rem] px-4 py-24 sm:px-6 lg:px-8 lg:py-32">
      <p className="font-mono text-[0.8125rem] text-muted-foreground">404</p>
      <h1 className="mt-3 text-[clamp(2.2rem,1.6rem+2.4vw,3.4rem)] leading-tight tracking-[-0.02em]">
        There is no page at this address.
      </h1>
      <p className="mt-5 max-w-[56ch] text-[1.125rem] text-muted-foreground">
        It may have moved when the documentation was reorganised. Search the documentation, or start from one of these.
      </p>
      <div className="mt-8 flex flex-wrap gap-3">
        <a href="/" className={cn(buttonVariants({ size: "lg" }), "h-11 px-5")}>
          The home page
        </a>
        <a href="/docs" className={cn(buttonVariants({ variant: "outline", size: "lg" }), "h-11 px-5")}>
          The documentation
        </a>
        <a href="/docs/recipes" className={cn(buttonVariants({ variant: "outline", size: "lg" }), "h-11 px-5")}>
          Recipes
        </a>
      </div>
    </div>
  </PageShell>
);
