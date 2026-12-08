import { Hydrate } from "@tanstack/react-start";
import { never } from "@tanstack/react-start/hydration";
import type { ReactNode } from "react";
import { CodeBlock } from "~/components/site/code-block";
import { Html } from "~/components/site/html";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "~/components/ui/tabs";
import type { LandingIslands } from "~/content/landing-view";
import { Frame } from "./frame";
import { ProtectTabs } from "./static-sections";

/**
 * The quick start in three languages. Interactive (Base UI tabs); every
 * panel is in the HTML, and without JavaScript all three are shown in turn.
 * The API step shows each framework's version in tabs of its own
 * (ChoiceTabs), which follow the reader's choice of framework.
 */
export const Quickstart = ({ data, children }: { data: LandingIslands["quickstart"]; children?: ReactNode }) => (
  <Frame id="quickstart" title="Protect an API in five minutes" intro={<Html html={data.intro} className="prose" />}>
    <Tabs defaultValue={data.tabs[0]?.id}>
      <TabsList
        activateOnFocus
        variant="line"
        aria-label="Show the quick start in"
        className="mb-6 h-auto w-full justify-start gap-4 border-b border-border pb-0"
      >
        {data.tabs.map((tab) => (
          <TabsTrigger
            key={tab.id}
            value={tab.id}
            className="h-10 flex-none px-0.5 text-[0.9375rem] text-muted-foreground data-active:font-semibold data-active:text-foreground"
          >
            {tab.label}
          </TabsTrigger>
        ))}
      </TabsList>
      {data.tabs.map((tab) => (
        <TabsContent key={tab.id} value={tab.id} keepMounted className="text-base">
          <h3 data-tab-heading="" className="sr-only text-[1.1875rem]">
            {tab.label}
          </h3>
          <ol className="flex flex-col gap-9">
            {tab.steps.map((step, index) => (
              <li key={step.title} className="grid gap-3">
                <h4 className="flex items-baseline gap-3 text-[1.0625rem] font-semibold">
                  <span className="font-mono text-[0.8125rem] font-normal text-muted-foreground">{index + 1}</span>
                  {step.title}
                </h4>
                {step.text ? (
                  <Html as="p" html={step.text} className="prose max-w-[66ch] text-muted-foreground" />
                ) : null}
                {"tabs" in step ? (
                  // The same route in every framework, with tabs that follow the reader's choice (server-rendered).
                  <Hydrate when={never()}>
                    <ProtectTabs />
                  </Hydrate>
                ) : (
                  <CodeBlock code={step.code} />
                )}
              </li>
            ))}
          </ol>
          <Html as="p" html={tab.more} className="prose mt-6" />
        </TabsContent>
      ))}
    </Tabs>
    {children}
  </Frame>
);
