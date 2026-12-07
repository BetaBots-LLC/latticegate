---
title: AI assistance in this project
status: living document
date: 2026-12-04
---

# AI assistance in this project

Cryptographic software depends on trust, and trust depends on knowing how the
software was made. This page says so plainly.

## What was done with AI

This repository was bootstrapped in December 2026 with heavy use of AI coding
agents (Anthropic's Claude models, driven through Claude Code) working under
the direction of the project's founder:

- **Research.** The reports in [research/](research/) were compiled by AI
  agents from public sources, then fact-checked by a second, independent agent
  that was told to assume they contained errors. Each report ends with a
  verification log. They can still be wrong; where a decision rests on a fact,
  follow the citation to the primary source.
- **Code.** The initial implementation of every crate, including the field
  arithmetic and the constant-time code of the ML-KEM and ML-DSA primitives,
  was written by AI agents from the text of the standards.
- **Tests.** The test harnesses were written by AI agents. The test *vectors*
  are not AI-generated: they are byte-for-byte copies of NIST's, Wycheproof's
  and C2SP's published files at pinned commits, and a script re-fetches them
  to prove it.
- **Review.** Each primitive was reviewed by independent AI agents with
  different briefs (conformance to the standard, side channels, robustness),
  and their findings were fixed with regression tests.

## What that review is not

> [!warning] AI review is not an audit
> No part of this project has been audited by an independent third party.
> Review by AI agents — however adversarial — is an additional layer of
> testing. This project will never describe it as an audit.

Independent work shows why the distinction matters: AI-assisted code has been
caught reintroducing known timing leaks into lattice code, and experienced
implementers who use these tools report that they are good at finding
well-scoped bugs and mediocre at fixing them. Sources are in
[research/11-oss-governance-audit.md](research/11-oss-governance-audit.md),
section 6.

## Human review status

The standard this project holds itself to is that **a named person has read
and accepts responsibility for every line of the primitives** before any
release that is not labelled experimental.

| Component | Drafted by | Human line-by-line review |
| --- | --- | --- |
| `latticegate-keccak` | AI | Pending |
| `latticegate-ct`, `latticegate-ct-grind` | AI | Pending |
| `latticegate-dit` | AI | Pending |
| `latticegate-rng` | AI | Pending |
| `latticegate-mlkem` | AI | Pending |
| `latticegate-mldsa` | AI | Pending |

When a component is reviewed, this table records who reviewed it, when, and at
which commit.

## What stands in for trust until then

Evidence that anyone can re-run, none of which depends on believing an AI:

- NIST ACVP, Wycheproof and C2SP CCTV vectors as release-blocking tests, with
  the number of cases asserted so that a test cannot silently do nothing;
- differential tests against independent implementations;
- checks on compiled binaries for secret-dependent branches, memory accesses
  and division instructions, with a deliberate leak as a control;
- a table mapping each normative requirement of the standards to the code
  that enforces it and the test that checks it.

## Rules for contributions

- Disclose AI assistance in the commit message (an `Assisted-by:` or
  `Co-Authored-By:` trailer naming the tool).
- A human signs off every commit and is responsible for it. Tools do not sign
  off.
- Changes to field arithmetic, sampling, encoding, comparison or selection
  code need a human reviewer who has read the corresponding part of the
  standard, whoever or whatever wrote the change.
- Do not paste code from other implementations, with or without an AI in
  between. The primitives are written from the standards.
