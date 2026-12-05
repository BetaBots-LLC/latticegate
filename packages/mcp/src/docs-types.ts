/** The shapes of the documents bundled by scripts/bundle-docs.mjs. @module */

/** One section of docs/errors.md. */
export interface ErrorEntry {
  /** The stable code, for example `ERR_JWT_EXPIRED`. */
  readonly code: string;
  /** The `kind` of the `LatticegateError`: `argument`, `policy`, `signature` ... */
  readonly kind: string;
  /** The functions that raise it. */
  readonly raisedBy: string;
  readonly means: string;
  readonly cause: string;
  readonly fix: string;
  /** `true` only for the two signature codes. */
  readonly possibleForgery: boolean;
  /** The corresponding Rust error variants, or "—". */
  readonly rust: { readonly jose: string; readonly core: string };
  /** The corresponding CLI exit status and error code, or "—". */
  readonly cli: string;
  /** The section on GitHub. */
  readonly url: string;
  /** The section as Markdown, with absolute links. */
  readonly markdown: string;
}

/** One page of docs/recipes. */
export interface Recipe {
  /** The file name without `.md`; `index` for the README. */
  readonly id: string;
  readonly title: string;
  /** The recipe's "Use it when" paragraph, as plain text. */
  readonly summary: string;
  /** The page on GitHub. */
  readonly url: string;
  /** The page as Markdown, with absolute links. */
  readonly markdown: string;
}
