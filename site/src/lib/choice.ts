// The reader's choices of framework and identity provider, kept across
// pages. A choice lives in two places: localStorage (so the next page knows
// it) and an attribute on <html> (data-choice-framework, data-choice-idp),
// which a stylesheet (src/lib/choice-css.ts) turns into the visible tab of every set of tabs
// (src/components/site/choice-tabs.tsx). The script in the page's <head> sets
// the attributes before the first paint, so a remembered choice never
// shifts the layout; src/enhance.ts changes them when the reader chooses.
// Without storage (private windows, blocked site data) nothing is
// remembered and every page shows its first tab; without JavaScript, too.
// That stylesheet is rendered on the server only: it reads the ids from
// start.manifest.ts, which the browser does not need.

/** The choices a page can follow. Their values are the ids of start.manifest.ts. */
export const CHOICE_GROUPS = ["framework", "idp"] as const;

export type ChoiceGroup = (typeof CHOICE_GROUPS)[number];

export const storageKey = (group: ChoiceGroup) => `latticegate:${group}`;
export const choiceAttribute = (group: ChoiceGroup) => `data-choice-${group}`;
export const VALUE = /^[a-z0-9-]{1,40}$/;

/**
 * Runs in <head>, before the body is parsed: marks the page as scripted
 * (data-js), applies the remembered choices, and lets `#with-<provider>`
 * open that provider's tab.
 */
export const choiceScript = `(()=>{const d=document.documentElement;d.setAttribute("data-js","");const ok=(v)=>typeof v==="string"&&${VALUE}.test(v);try{for(const g of ${JSON.stringify(CHOICE_GROUPS)}){const v=localStorage.getItem("latticegate:"+g);if(ok(v))d.setAttribute("data-choice-"+g,v)}}catch{}const m=/^#with-([a-z0-9-]{1,40})$/.exec(location.hash);if(m)d.setAttribute("data-choice-idp",m[1])})()`;
