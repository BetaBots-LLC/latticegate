import type { ElementType } from "react";

type HtmlProps = { html: string; as?: ElementType; className?: string; id?: string };

/**
 * HTML rendered at build time from the repository's Markdown (trusted input:
 * this repository's own files and this site's copy, never user content).
 */
export const Html = ({ html, as: Tag = "span", className, id }: HtmlProps) => (
  // biome-ignore lint/security/noDangerouslySetInnerHtml: Markdown rendered at build time from the repository and this site's copy
  <Tag className={className} id={id} dangerouslySetInnerHTML={{ __html: html }} />
);
