// Frequently asked questions. Hand-written answers, each restating what the
// linked repository document says; versions, runtimes and framework names
// come from src/content/facts.ts. The same items feed the FAQ section, its
// FAQPage JSON-LD and /index.md, so the three cannot disagree.

import { frameworks, license, nodeVersion, runtimes, rustVersion } from "./facts";
import type { Md } from "./landing";

export type FaqItem = { id: string; question: string; answer: Md[] };

const list = (items: string[]) =>
  items.length <= 1 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;

export const faq: FaqItem[] = [
  {
    id: "audited",
    question: "Is latticegate audited?",
    answer: [
      "No. The primitives have had neither an independent audit nor a line-by-line human review yet. They are tested against the NIST ACVP, Wycheproof and C2SP CCTV vectors, compared with independent implementations, and their compiled code is checked for secret-dependent timing. Review by AI agents was used as well, and is not an audit.",
      "The steps that would change the answer, in order, are in [Compliance and claims](/docs/concepts/compliance).",
    ],
  },
  {
    id: "fips",
    question: "Is it FIPS validated?",
    answer: [
      "No. latticegate implements the algorithms of FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA), but it is not a FIPS 140-3 validated module and holds no CAVP algorithm certificates.",
      "If you need validated cryptography now, use a module whose certificate covers the algorithms you need, in an operating environment listed on that certificate. As of December 2026 the open-source modules with FIPS 140-3 certificates that include ML-KEM and ML-DSA are AWS-LC, the Go Cryptographic Module and the OpenSSL FIPS provider ([details](/docs/concepts/compliance#if-you-need-validated-cryptography-now)).",
    ],
  },
  {
    id: "production",
    question: "Can I use it in production?",
    answer: [
      "Not to protect production secrets yet. Every 0.x release is experimental and unaudited, and no release is supported for protecting production secrets ([security policy](/docs/project/security)).",
      "You can use it today to evaluate the approach, build prototypes, and measure what post-quantum tokens do to your cookies, proxies and load balancers before you depend on them. [Versioning](/docs/concepts/versioning) says what each version number promises.",
    ],
  },
  {
    id: "token-size",
    question: "Why are the tokens so big?",
    answer: [
      "ML-DSA signatures are much larger than the ECDSA and RSA signatures in today's tokens, so an ML-DSA-65 token is about 4.7 KB: more than the 4,096 bytes a browser must keep per cookie.",
      "Keep the token on the server behind a small opaque session cookie (`createSessionManager`), or send it in an `Authorization` header between services. `latticegate doctor` and `policy.tokenBudget` check it against your limits: [Check whether tokens fit](/docs/recipes/token-size).",
    ],
  },
  {
    id: "identity-provider",
    question: "Does it replace my identity provider?",
    answer: [
      "No. Keep your provider for sign-in. latticegate issues and checks your own ML-DSA access tokens for your APIs (`createIssuer`, `requireAuth`, `AuthLayer`); the provider's own tokens stay classical until it offers ML-DSA.",
      "Next on the [roadmap](/docs/project/roadmap): verifying Clerk, Auth0 or Okta tokens at the edge and exchanging them for ML-DSA tokens between your services. A self-hostable post-quantum identity provider comes later, after an independent audit.",
    ],
  },
  {
    id: "other-libraries",
    question: "How is it different from other ML-DSA libraries?",
    answer: [
      "Most ML-DSA libraries give you a primitive: sign and verify bytes. latticegate is built around protecting an API: RFC 9964 tokens and keys, an issuer with key rotation, middleware that accepts only post-quantum access tokens, policy profiles with dates and sources, size checks for your infrastructure, and the same API shape in Rust, TypeScript and the command line.",
      "Its ML-KEM and ML-DSA are its own Rust implementations, which is also why they are unaudited. A second backend, AWS-LC behind the same interface, is planned for 0.2 ([roadmap](/docs/project/roadmap)).",
    ],
  },
  {
    id: "runtimes",
    question: "Which languages and runtimes does it support?",
    answer: [
      `Rust ${rustVersion} or later, and the \`latticegate\` command-line tool, with prebuilt binaries for Linux, macOS and Windows. JavaScript and TypeScript through the npm package, a WebAssembly build for ${list(runtimes)} (Node.js ${nodeVersion} or later).`,
      `API middleware for ${list(frameworks)}, and a Tower layer for axum in Rust ([JavaScript guide](/docs/guides/javascript#where-it-runs), [Rust guide](/docs/guides/axum)).`,
    ],
  },
  {
    id: "licence",
    question: "What is the licence?",
    answer: [
      `Every crate and package is licensed under ${license.replace(" OR ", " or ")}, at your option. The licence texts are in the repository: [Apache-2.0](https://github.com/BetaBots-LLC/latticegate/blob/main/LICENSE-APACHE) and [MIT](https://github.com/BetaBots-LLC/latticegate/blob/main/LICENSE-MIT).`,
    ],
  },
  {
    id: "ai",
    question: "Was it written with AI?",
    answer: [
      "Largely, and the project says so. AI coding agents wrote the initial implementation of every crate from the text of the standards, under the direction of the project's founder, and independent AI agents examined each primitive. The test vectors are not AI-generated: they are byte-for-byte copies of the files NIST, Wycheproof and C2SP publish.",
      "Before any release that is not labelled experimental, a named person must have read and accepted every line of the primitives ([how AI is used here](/docs/project/ai-assistance)).",
    ],
  },
];
