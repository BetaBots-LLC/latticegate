/**
 * better-auth's type definitions (`@better-auth/core`, init options) import
 * `Database` from `bun:sqlite`, for its Bun SQLite database option. This
 * package is type-checked with `skipLibCheck: false` and without Bun's types,
 * so the module is declared here for `latticegate/better-auth`. Not emitted:
 * nothing in `dist/` refers to it.
 */
declare module "bun:sqlite" {
  export class Database {}
}
