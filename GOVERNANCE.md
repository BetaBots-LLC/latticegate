# Governance

How decisions are made in latticegate today, written down so that nobody has
to guess. It describes a young project with one maintainer and will change as
that changes.

## Who decides

- **Steward.** [Beta Bots LLC](https://github.com/BetaBots-LLC) hosts the
  repository and holds the package names. The code is and stays under
  Apache-2.0 OR MIT; there is no contributor licence agreement.
  Contributions are accepted under the same two licences, and each commit
  is signed off under the Developer Certificate of Origin
  ([CONTRIBUTING.md](CONTRIBUTING.md)).
- **Maintainers.** People with merge rights. Today that is the founder
  ([ashaller2017](https://github.com/ashaller2017)). Maintainers review and
  merge pull requests, cut releases and handle security reports.
- **Contributors.** Everyone who opens an issue, a discussion or a pull
  request.

Decisions are made in the open, on the issue or pull request they concern.
The maintainers aim for agreement; where there is none, the founder decides
and writes down why.

## What needs more than a pull request

| Change | Needs |
| --- | --- |
| Architecture, a new dependency in a primitive crate, a new algorithm, a change of defaults | A decision record in [docs/decisions/](docs/decisions/), merged before or with the code |
| A policy profile | A citation to the primary source for every rule it adds or changes |
| Any claim of audit, validation, compliance or approval | The evidence [docs/compliance.md](docs/compliance.md) names for that claim |
| Code in `crates/keccak`, `crates/ct`, `crates/mlkem` or `crates/mldsa` | The rules in [CONTRIBUTING.md](CONTRIBUTING.md), passing constant-time checks, and no weakened test vector |

Once the project has two maintainers, changes to the primitive crates and to
the token verifier will need a review from a maintainer who did not write
them. Until then, that review is the open item recorded in
[docs/ai-assistance.md](docs/ai-assistance.md).

## Becoming a maintainer

Sustained, careful contributions: several merged pull requests, reviews of
other people's work, and judgment the existing maintainers trust,
particularly about what the project may claim. An existing maintainer
proposes the person in a public issue; the maintainers decide.

## Releases

A release is a tag on `main` with every CI job passing, the long
known-answer runs of `scripts/deep-vectors.sh` recorded for that commit, and
an entry in [CHANGELOG.md](CHANGELOG.md). The procedure, and how the
registries are set up to accept releases from this repository without stored
tokens, is in [docs/releasing.md](docs/releasing.md); what a version number
promises is in [docs/versioning.md](docs/versioning.md). Version numbers are tied to
evidence, not to features: 1.0 of the primitives waits for an independent
audit ([docs/roadmap.md](docs/roadmap.md#assurance-track-runs-alongside-gates-the-version-numbers)).

## Security

Vulnerabilities are reported and handled privately, as
[SECURITY.md](SECURITY.md) describes. Conduct is covered by the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Changing this document

By pull request, like everything else.
