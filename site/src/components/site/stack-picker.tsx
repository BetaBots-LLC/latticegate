import { createServerOnlyFn } from "@tanstack/react-start";
import { ArrowRightIcon } from "lucide-react";
import { buttonVariants } from "~/components/ui/button";
import { cn } from "~/lib/utils";
import { frameworks as allFrameworks, providers as allProviders } from "../../../start.manifest.ts";

// Rendered on the server only, inside <Hydrate when={never()}>: the browser
// keeps the HTML and does not receive start.manifest.ts.
const getStack = createServerOnlyFn(() => ({
  frameworks: allFrameworks.map(({ id, name }) => ({ id, name })),
  providers: allProviders.map(({ id, name }) => ({ id, name })),
}));

const hrefOf = (framework: string, provider: string) =>
  provider === "none" ? `/docs/start/${framework}` : `/docs/start/${framework}#with-${provider}`;

/**
 * Choose a framework, then an identity provider, and open the matching quick
 * start. Two groups of native radio buttons and one link per combination;
 * CSS shows the link of the checked pair (src/lib/choice-css.ts), so it works
 * without JavaScript and from the keyboard (Tab between the groups, the
 * arrow keys within one). With JavaScript, following the link also
 * remembers the choice for the tabs of every page (src/enhance.ts).
 */
export const StackPicker = ({ className }: { className?: string }) => {
  const { frameworks, providers } = getStack();
  return (
    <div className={cn("stack-picker grid gap-6", className)}>
      <fieldset>
        <legend className="mb-2.5 text-[0.875rem] font-semibold">Framework</legend>
        <div className="flex flex-wrap gap-2">
          {frameworks.map((framework, index) => (
            <label key={framework.id} className="stack-option">
              <input
                type="radio"
                name="stack-framework"
                value={framework.id}
                defaultChecked={index === 0}
                className="sr-only"
              />
              {framework.name}
            </label>
          ))}
        </div>
      </fieldset>
      <fieldset>
        <legend className="mb-2.5 text-[0.875rem] font-semibold">Identity provider</legend>
        <div className="flex flex-wrap gap-2">
          {providers.map((provider, index) => (
            <label key={provider.id} className="stack-option">
              <input
                type="radio"
                name="stack-idp"
                value={provider.id}
                defaultChecked={index === 0}
                className="sr-only"
              />
              {provider.name}
            </label>
          ))}
        </div>
      </fieldset>
      <div className="min-h-11">
        {frameworks.map((framework) => (
          <div key={framework.id} data-stack-framework={framework.id}>
            {providers.map((provider) => (
              <a
                key={provider.id}
                href={hrefOf(framework.id, provider.id)}
                data-stack-idp={provider.id}
                data-stack-link={`${framework.id} ${provider.id}`}
                className={cn(
                  buttonVariants({ size: "lg" }),
                  "h-auto min-h-11 gap-2 px-5 py-2 text-left text-[0.9375rem] whitespace-normal",
                )}
              >
                <span>
                  {framework.name} quick start
                  {provider.id === "none" ? "" : `, with ${provider.name}`}
                </span>
                <ArrowRightIcon aria-hidden="true" className="size-4 shrink-0" />
              </a>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
};
