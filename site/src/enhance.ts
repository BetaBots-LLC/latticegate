// The behaviour outside React, through delegated listeners, for static and
// hydrated markup alike: every copy button of the site (the result is
// announced in the page's polite live region, #announcer), and the tabs and
// the stack picker that follow the reader's choice of framework and identity
// provider (src/lib/choice.ts says how a choice is kept and shown).

import { CHOICE_GROUPS, type ChoiceGroup, choiceAttribute, storageKey, VALUE } from "./lib/choice";

const announce = (message: string) => {
  const region = document.getElementById("announcer");
  if (!region) return;
  region.textContent = "";
  // A new text node after clearing makes screen readers repeat a repeated message.
  window.setTimeout(() => {
    region.textContent = message;
  }, 50);
};

const textFor = (button: HTMLElement) => {
  const explicit = button.dataset.copy;
  if (explicit !== undefined && explicit !== "") return explicit;
  return button.closest("figure")?.querySelector("pre code")?.textContent ?? "";
};

const showState = (button: HTMLElement, state: "copied" | "failed") => {
  const label = button.querySelector<HTMLElement>("[data-copy-label]");
  if (state === "copied") button.dataset.copied = "";
  if (label) label.textContent = state === "copied" ? "Copied" : "Select and copy";
  window.setTimeout(() => {
    delete button.dataset.copied;
    if (label) label.textContent = "Copy";
  }, 2000);
};

const onClick = async (event: MouseEvent) => {
  const target = event.target instanceof Element ? event.target.closest<HTMLElement>("[data-copy-button]") : null;
  if (!target) return;
  try {
    await navigator.clipboard.writeText(textFor(target));
    showState(target, "copied");
    announce("Copied to the clipboard.");
  } catch {
    showState(target, "failed");
    announce("Could not copy. Select the text and copy it with your keyboard.");
  }
};

// ------------------------------------------------------------- choices ---

const isGroup = (value: string | undefined): value is ChoiceGroup =>
  (CHOICE_GROUPS as readonly (string | undefined)[]).includes(value);

/** Kept for the next page; a browser without storage (or with it blocked) just forgets. */
const remember = (group: ChoiceGroup, value: string) => {
  try {
    localStorage.setItem(storageKey(group), value);
  } catch {
    // Nothing to do: the page works without it.
  }
};

/** Brings each set of tabs' ARIA state in line with the choice the CSS shows. */
const syncTabs = (group?: ChoiceGroup) => {
  for (const tabs of document.querySelectorAll<HTMLElement>(".choice-tabs")) {
    const own = tabs.dataset.choiceGroup;
    if (!isGroup(own) || (group && own !== group)) continue;
    const chosen = document.documentElement.getAttribute(choiceAttribute(own));
    const buttons = [...tabs.querySelectorAll<HTMLElement>(':scope > [role="tablist"] > [data-choice-tab]')];
    const active = buttons.find((button) => button.dataset.choiceTab === chosen) ?? buttons[0];
    for (const button of buttons) {
      button.setAttribute("aria-selected", String(button === active));
      button.tabIndex = button === active ? 0 : -1;
    }
    // On a narrow screen the tab list scrolls sideways: bring the chosen tab into it.
    const list = active?.parentElement;
    if (active && list && list.scrollWidth > list.clientWidth) {
      const left = active.offsetLeft - list.offsetLeft;
      if (left < list.scrollLeft || left + active.offsetWidth > list.scrollLeft + list.clientWidth) {
        list.scrollLeft = Math.max(0, left - 16);
      }
    }
  }
};

const choose = (group: ChoiceGroup, value: string, store: boolean) => {
  if (!VALUE.test(value)) return;
  document.documentElement.setAttribute(choiceAttribute(group), value);
  if (store) remember(group, value);
  syncTabs(group);
};

const onTabClick = (event: MouseEvent) => {
  const tab = event.target instanceof Element ? event.target.closest<HTMLElement>("[data-choice-tab]") : null;
  const group = tab?.closest<HTMLElement>(".choice-tabs")?.dataset.choiceGroup;
  if (!tab?.dataset.choiceTab || !isGroup(group)) return;
  // Every set of tabs of this group changes; the one clicked stays where it is on the screen.
  const before = tab.getBoundingClientRect().top;
  choose(group, tab.dataset.choiceTab, true);
  window.scrollBy(0, tab.getBoundingClientRect().top - before);
};

/** The arrow keys, Home and End move between tabs, and select the tab they reach (as WAI-ARIA's tabs pattern). */
const onTabKey = (event: KeyboardEvent) => {
  const tab = event.target instanceof Element ? event.target.closest<HTMLElement>("[data-choice-tab]") : null;
  const list = tab?.parentElement;
  if (!tab || !list) return;
  const tabs = [...list.querySelectorAll<HTMLElement>(":scope > [data-choice-tab]")];
  const index = tabs.indexOf(tab);
  const target =
    event.key === "ArrowRight"
      ? tabs[(index + 1) % tabs.length]
      : event.key === "ArrowLeft"
        ? tabs[(index - 1 + tabs.length) % tabs.length]
        : event.key === "Home"
          ? tabs[0]
          : event.key === "End"
            ? tabs.at(-1)
            : undefined;
  if (!target) return;
  event.preventDefault();
  target.click();
  target.focus();
};

/** Following a quick start from the stack picker remembers both choices. */
const onPickerLink = (event: MouseEvent) => {
  const link = event.target instanceof Element ? event.target.closest<HTMLElement>("[data-stack-link]") : null;
  const [framework, provider] = link?.dataset.stackLink?.split(" ") ?? [];
  if (!framework || !provider) return;
  choose("framework", framework, true);
  choose("idp", provider, true);
};

/** An in-page link to `#with-<provider>` opens that provider's tab. */
const onHash = () => {
  const match = /^#with-([a-z0-9-]{1,40})$/.exec(window.location.hash);
  if (match?.[1]) choose("idp", match[1], false);
};

export const installEnhancements = () => {
  // Copy buttons are hidden by CSS until this attribute is present.
  document.documentElement.dataset.enhanced = "";
  document.addEventListener("click", (event) => {
    onClick(event).catch(() => announce("Could not copy."));
    onTabClick(event);
    onPickerLink(event);
  });
  document.addEventListener("keydown", onTabKey);
  window.addEventListener("hashchange", onHash);
  syncTabs();
};
