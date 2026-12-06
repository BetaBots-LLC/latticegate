import { Html } from "~/components/site/html";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "~/components/ui/accordion";
import type { LandingIslands } from "~/content/landing-view";
import { Frame } from "./frame";

/**
 * Questions people ask. Interactive (Base UI accordion); the answers are in
 * the HTML, findable with the browser's find, and shown in full without
 * JavaScript. The same items are the page's FAQPage JSON-LD and the FAQ of /index.md.
 */
export const Faq = ({ items }: { items: LandingIslands["faq"] }) => (
  <Frame id="faq" title="Questions">
    <Accordion multiple className="max-w-[52rem] border-t border-border">
      {items.map((item) => (
        <AccordionItem key={item.id} value={item.id} id={`faq-${item.id}`} className="border-b border-border">
          <AccordionTrigger className="py-4 text-[1.0625rem] font-semibold hover:no-underline">
            {item.question}
          </AccordionTrigger>
          <AccordionContent keepMounted hiddenUntilFound className="prose max-w-[66ch] text-base">
            {item.answer.map((paragraph) => (
              <Html key={paragraph} as="p" html={paragraph} />
            ))}
          </AccordionContent>
        </AccordionItem>
      ))}
    </Accordion>
  </Frame>
);
