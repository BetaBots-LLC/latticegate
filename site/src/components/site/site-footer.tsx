import { version } from "virtual:docs/nav";
import { ORGANISATION, REPOSITORY } from "~/site";
import { Mark } from "./mark";

const columns = [
  {
    title: "Project",
    links: [
      { label: "Source on GitHub", href: REPOSITORY },
      { label: "Changelog", href: "/docs/project/changelog" },
      { label: "Security policy", href: "/docs/project/security" },
      { label: "Contributing", href: "/docs/project/contributing" },
    ],
  },
  {
    title: "This site",
    links: [
      { label: "Documentation", href: "/docs" },
      { label: "Contact", href: "/contact" },
      { label: "Privacy", href: "/privacy" },
      { label: "Terms", href: "/terms" },
    ],
  },
  {
    title: "For machines",
    links: [
      { label: "llms.txt", href: "/llms.txt" },
      { label: "llms-full.txt", href: "/llms-full.txt" },
      { label: "This page as Markdown", href: "/index.md" },
      { label: "Sitemap", href: "/sitemap.xml" },
    ],
  },
];

/** The footer every page shares. */
export const SiteFooter = ({ markdown = "/index.md" }: { markdown?: string }) => (
  <footer className="mt-24 border-t border-border" data-print-hide="">
    <div className="mx-auto grid max-w-[90rem] gap-10 px-4 py-12 sm:px-6 md:grid-cols-[1.4fr_repeat(3,1fr)] lg:px-8">
      <div className="flex flex-col gap-3 text-[0.9375rem]">
        <a href="/" className="flex w-fit items-center gap-2.5 rounded-md">
          <Mark className="size-6" />
          <span className="font-semibold">latticegate</span>
        </a>
        <p className="max-w-[34ch] text-muted-foreground">
          Version {version}. Experimental and unaudited: do not rely on it to protect production secrets yet.
        </p>
        <p className="text-muted-foreground">Maintained by {ORGANISATION.name}. Licensed under Apache-2.0 or MIT.</p>
      </div>
      {columns.map((column) => (
        <nav key={column.title} aria-label={column.title}>
          <p className="mb-3 text-[0.8125rem] font-semibold">{column.title}</p>
          <ul className="flex flex-col gap-2 text-[0.9375rem]">
            {column.links.map((link) => (
              <li key={link.label}>
                <a
                  href={link.label === "This page as Markdown" ? markdown : link.href}
                  className="text-muted-foreground transition-colors hover:text-foreground"
                >
                  {link.label}
                </a>
              </li>
            ))}
          </ul>
        </nav>
      ))}
    </div>
    <div className="border-t border-border">
      <p className="mx-auto max-w-[90rem] px-4 py-5 text-[0.8125rem] text-muted-foreground sm:px-6 lg:px-8">
        This site sets no cookies, runs no analytics and loads nothing from other sites.
      </p>
    </div>
  </footer>
);
