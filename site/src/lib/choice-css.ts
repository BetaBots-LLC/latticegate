// The stylesheet of the reader's choices (src/lib/choice.ts): for every
// framework and identity provider of start.manifest.ts, the tab it selects
// in every set of tabs that has it, and the stack picker's link for the
// checked pair. Rendered into each page's <head> on the server only.

import { frameworks, providers } from "../../start.manifest.ts";
import type { ChoiceGroup } from "./choice";

const ids: Record<ChoiceGroup, string[]> = {
  framework: frameworks.map((framework) => framework.id),
  idp: providers.map((provider) => provider.id),
};

const rules = (group: ChoiceGroup, value: string) => {
  const scope = `:root[data-choice-${group}="${value}"] .choice-tabs[data-choice-group="${group}"]:has(>[data-choice-panel="${value}"])`;
  return [
    `${scope}>[data-choice-panel]{display:none}`,
    `${scope}>[data-choice-panel="${value}"]{display:block}`,
    `${scope}>[role=tablist] [data-choice-tab]{--on:0}`,
    `${scope}>[role=tablist] [data-choice-tab="${value}"]{--on:1}`,
  ];
};

/**
 * The tab a choice selects, for every value of every group, and the stack
 * picker's link for the checked framework and provider. Unlayered, so it
 * wins over the base rules in src/styles.css.
 */
export const choiceCss = [
  ...(Object.keys(ids) as ChoiceGroup[]).flatMap((group) => ids[group].flatMap((value) => rules(group, value))),
  ...ids.framework.map(
    (value) =>
      `.stack-picker:has([name=stack-framework][value="${value}"]:checked) [data-stack-framework="${value}"]{display:block}`,
  ),
  ...ids.idp.map(
    (value) =>
      `.stack-picker:has([name=stack-idp][value="${value}"]:checked) [data-stack-idp="${value}"]{display:inline-flex}`,
  ),
].join("\n");
