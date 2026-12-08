import { createContext, type ReactNode, useContext, useId } from "react";
import type { ChoiceGroup } from "~/lib/choice";
import { cn } from "~/lib/utils";

/** `anchor`: the panel's id when it must be linkable (`with-clerk`). */
export type ChoiceOption = { value: string; label: string; anchor?: string };

const panelId = (base: string, value: string, anchor?: string) => anchor || `${base}-panel-${value}`;

const Base = createContext("");

type ChoiceTabsProps = {
  /** Which choice the tabs follow: the framework, or the identity provider. */
  group: ChoiceGroup;
  options: ChoiceOption[];
  /** Without JavaScript: only the first panel (code tabs), or every panel under its heading (steps). */
  nojs?: "first" | "all";
  /** The tab list's accessible name. */
  label: string;
  /** ChoicePanel elements, in the order of `options`. */
  children: ReactNode;
  className?: string;
};

/**
 * Tabs that follow the reader's choice across pages. Static markup: which
 * panel shows is decided by CSS from an attribute on <html> (src/lib/choice.ts),
 * set before the first paint from the remembered choice, so the page never
 * shifts; src/enhance.ts handles clicks and the arrow keys, for every set of
 * tabs of the page at once. A set without the chosen value shows its first
 * panel. Without JavaScript the tab list is hidden and the first panel (or
 * every panel, with nojs="all") shows.
 */
export const ChoiceTabs = ({ group, options, nojs = "first", label, children, className }: ChoiceTabsProps) => {
  const base = useId();
  return (
    <div className={cn("choice-tabs", className)} data-choice-group={group} data-nojs={nojs}>
      <div role="tablist" aria-label={label} className="choice-tablist">
        {options.map((option, index) => (
          <button
            key={option.value}
            type="button"
            role="tab"
            id={`${base}-tab-${option.value}`}
            aria-controls={panelId(base, option.value, option.anchor)}
            aria-selected={index === 0}
            tabIndex={index === 0 ? 0 : -1}
            data-choice-tab={option.value}
          >
            {option.label}
          </button>
        ))}
      </div>
      <Base.Provider value={base}>{children}</Base.Provider>
    </div>
  );
};

type ChoicePanelProps = {
  value: string;
  /** An id to link to (`with-clerk`); the panel's own id otherwise. */
  anchor?: string;
  children: ReactNode;
};

/** One panel of ChoiceTabs. */
export const ChoicePanel = ({ value, anchor, children }: ChoicePanelProps) => {
  const base = useContext(Base);
  return (
    <div
      role="tabpanel"
      id={panelId(base, value, anchor)}
      aria-labelledby={`${base}-tab-${value}`}
      data-choice-panel={value}
      className="choice-panel"
    >
      {children}
    </div>
  );
};
