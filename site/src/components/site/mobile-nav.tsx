import { MenuIcon } from "lucide-react";
import { useState } from "react";
import { DocsNav } from "~/components/docs/docs-nav";
import { Button } from "~/components/ui/button";
import { ScrollArea } from "~/components/ui/scroll-area";
import { Separator } from "~/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "~/components/ui/sheet";
import { primaryNav } from "~/site";

export type SectionLink = { id: string; label: string };

/** Navigation on small screens: the site's links, this page's sections, and the documentation. */
export const MobileNav = ({ current, sections = [] }: { current?: string; sections?: SectionLink[] }) => {
  const [open, setOpen] = useState(false);
  const close = () => setOpen(false);
  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger
        render={
          <Button variant="outline" size="icon" data-requires-js="" className="md:hidden" aria-label="Open the menu" />
        }
      >
        <MenuIcon aria-hidden="true" />
      </SheetTrigger>
      <SheetContent side="left" className="w-[86vw] max-w-sm gap-0 p-0">
        <SheetHeader className="border-b border-border px-5 py-4">
          <SheetTitle className="font-semibold">Menu</SheetTitle>
          <SheetDescription className="sr-only">Links to the pages of this site.</SheetDescription>
        </SheetHeader>
        <ScrollArea className="min-h-0 flex-1">
          <nav aria-label="Site" className="flex flex-col gap-6 px-5 py-5">
            <ul className="flex flex-col gap-1">
              <li>
                <a href="/" className="block py-1 text-[0.9375rem]" onClick={close}>
                  Home
                </a>
              </li>
              {primaryNav.map((item) => (
                <li key={item.href}>
                  <a href={item.href} className="block py-1 text-[0.9375rem]" onClick={close}>
                    {item.label}
                  </a>
                </li>
              ))}
            </ul>
            {sections.length > 0 ? (
              <>
                <Separator />
                <section aria-labelledby="mobile-on-this-page">
                  <p id="mobile-on-this-page" className="mb-2 text-[0.8125rem] font-semibold">
                    On this page
                  </p>
                  <ul className="flex flex-col gap-1">
                    {sections.map((section) => (
                      <li key={section.id}>
                        <a
                          href={`#${section.id}`}
                          className="block py-1 text-[0.875rem] text-muted-foreground"
                          onClick={close}
                        >
                          {section.label}
                        </a>
                      </li>
                    ))}
                  </ul>
                </section>
              </>
            ) : null}
            <Separator />
            <DocsNav current={current} />
          </nav>
        </ScrollArea>
      </SheetContent>
    </Sheet>
  );
};
