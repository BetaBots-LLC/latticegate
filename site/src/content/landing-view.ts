// The landing page's content as HTML strings, built on the server during
// prerendering. The static sections read buildLandingView() through
// createServerOnlyFn; the interactive ones (the quick-start tabs, the FAQ)
// receive buildLandingIslands() through their route loader.

import { release, runtimes, version } from "./facts";
import { faq } from "./faq";
import {
  adopt,
  assistants,
  checks,
  contributing,
  hero,
  pieces,
  protectTabs,
  quickstart,
  roadmap,
  stack,
  why,
} from "./landing";
import { inlineHtml, plainText } from "./markdown";

const html = inlineHtml;

export const buildLandingView = () => ({
  hero: {
    heading: hero.heading,
    spec: html(hero.spec),
    lede: html(hero.lede),
    status: { ...hero.status, text: html(hero.status.text) },
    install: hero.install,
    binaries: html(hero.binaries),
  },
  why: {
    paragraphs: why.paragraphs.map(html),
    timeline: why.timeline,
    timelineNote: html(why.timelineNote),
  },
  pieces: {
    intro: html(pieces.intro),
    rows: pieces.rows.map((row) => ({ name: html(row.name), text: html(row.text) })),
  },
  checks: {
    intro: html(checks.intro),
    done: checks.done.map(html),
    notDone: checks.notDone.map((item) => ({
      statement: html(item.statement),
      answer: item.answer,
      detail: item.detail ? html(item.detail) : "",
      next: html(item.next),
    })),
    closing: html(checks.closing),
  },
  assistants: {
    intro: html(assistants.intro),
    rows: assistants.rows.map((row) => ({ entry: html(row.entry), what: html(row.what), best: html(row.best) })),
    mcp: assistants.mcp,
  },
  adopt: {
    size: html(adopt.size),
    doctor: adopt.doctor,
    doctorNote: html(adopt.doctorNote),
    classicalIntro: html(adopt.classicalIntro),
    classical: adopt.classical.map(html),
    timing: html(adopt.timing),
  },
  quickstartTour: quickstart.tour,
  protectTabs,
  stack: { intro: html(stack.intro), newcomers: html(stack.newcomers) },
  roadmap: { intro: html(roadmap.intro), items: roadmap.items },
  contributing: { intro: html(contributing.intro), items: contributing.items.map(html) },
});

export type LandingView = ReturnType<typeof buildLandingView>;

export const buildLandingIslands = () => ({
  quickstart: {
    intro: html(quickstart.intro),
    tabs: quickstart.tabs.map((tab) => ({
      id: tab.id,
      label: tab.label,
      more: html(tab.more),
      // A step with tabs renders them on the server only (ProtectTabs): its code stays out of the hydration data.
      steps: tab.steps.map((step) => ({
        title: step.title,
        text: step.text ? html(step.text) : "",
        ...(step.tabs ? { tabs: step.tabs } : { code: step.code }),
      })),
    })),
  },
  faq: faq.map((item) => ({ id: item.id, question: item.question, answer: item.answer.map(html) })),
  head: {
    version,
    released: release.date,
    runtimes,
    faq: faq.map((item) => ({ question: item.question, answer: item.answer.map(plainText).join(" ") })),
  },
});

export type LandingIslands = ReturnType<typeof buildLandingIslands>;
