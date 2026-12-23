#!/usr/bin/env python3
"""Decides which groups of CI jobs a change needs, and whether the selected ones passed.

    python3 scripts/ci-areas.py          # reads changed paths, one per line, from standard input
    python3 scripts/ci-areas.py --all    # every group (pushes to main, the weekly run, manual runs)
    python3 scripts/ci-areas.py --github # job `changes` of .github/workflows/ci.yml (below)
    python3 scripts/ci-areas.py --gate   # job `ci`: every job's result, from $NEEDS

The first three print `group=true` or `group=false` lines (the format of
$GITHUB_OUTPUT) and `fuzz_targets=` followed by the fuzz targets to run,
separated by spaces. A path that matches no rule turns on nothing, so a
change to documentation alone runs only the documentation checks.

What a pull-request run checks
------------------------------

Every run of a pull request checks the groups of the pull request's whole
diff: from its base to the merge commit the workflow checks out (HEAD^1 to
HEAD), the same on every push. Nothing is carried from one run to the next.
A push to main, the weekly run and a run started by hand check everything,
and so does a pull request with the label `ci:full`, which --github reads
through the API when the run starts (`pull-requests: read`), so that adding
the label and re-running the jobs is enough.

A change to the CI definition (.github/workflows/ci.yml, .github/actions/,
this script) turns on every group. The two long groups, `ct` and `long`,
are left out only when all of these hold, and a change that cannot be shown
to satisfy them turns them on:
  - nothing under .github/actions/ changed, and no file the long jobs run
    (LONG_JOB_FILES) changed;
  - ci.yml has the same job ids before and after, the same lines outside the
    blocks of its jobs (the settings before `jobs:`, any other top-level key,
    any line no job's block holds), and the same block for each of the long
    jobs (LONG_JOBS) and of the jobs every group depends on (SHARED_JOBS: the
    selection and the gate). A job's block is its `  <id>:` line, the lines
    indented under it, and the blank and comment lines before and after it
    (those between two jobs count for both).
Their own paths (the primitives, the vectors) still turn them on, as for any
change. A change to .gitattributes (which decides the bytes of every file a
checkout writes, on Windows above all) turns on everything. Read from
standard input, where the two versions of ci.yml are unknown, a change to it
turns on everything.

--github writes the outputs to $GITHUB_OUTPUT and prints the same fixed
words; the table of groups and reasons goes to $GITHUB_STEP_SUMMARY only, and
any text from the event or the repository's paths in it is reduced to
[A-Za-z0-9._/-].

Job `ci` (--gate) passes only if `changes` succeeded, no job failed or was
cancelled, and every job of every selected group succeeded; a job skipped
because its group was not selected is fine. Every job of ci.yml belongs to a
group in JOBS or is one of OTHER_JOBS, and `ci` waits for all of them
(scripts/test_ci_areas.py and scripts/check-ci-workflow.mjs check both).

What is still slow: a fix pushed to a large pull request runs every group the
pull request touches, however small the fix. A merge queue would let pull
requests run less and check the merge once; it is a repository setting.

Groups:
  rust        the Rust workspace (with its member examples/axum): lint, tests, MSRV,
              dependency policy
  primitives  the assurance jobs on the primitives: no_std, interop, vendored
              vectors, the SLH-DSA surface, stack and assembly checks
  ct          the constant-time checks under Valgrind, and the division scan: the
              same paths as primitives
  long        the slow known-answer runs (SHA-3 large data, a million ML-KEM cases,
              SLH-DSA signature generation with the "s" parameter sets)
  js          the npm packages, the examples, the recipes, the parity of the
              token exchange with latticegate-tower, and the starter, whose
              templates are made from site/start.manifest.ts and whose output
              examples/<framework>/ must be (checked, then installed and tested)
  site        the website (site/) and everything it is built from: every
              Markdown file, llms.txt, the version, the examples and profiles
              the landing page quotes, and examples/axum, which the axum
              quick start shows
  go          the Go module (go/) and what it is checked against: the
              adapter cases it runs, the policy profiles it copies, its
              generator, the token interop with Rust and TypeScript
  py          the Python package (bindings/python/) and what it is built
              from and checked against: the Rust crates it binds, the
              adapter cases it runs, its side of the token interop
  signers     the AWS KMS signers (signers/aws-kms, outside the Cargo
              workspace, and packages/aws-kms), the local stand-in for KMS
              they are tested against (tools/kms-stand-in), and what they
              are built on: latticegate-jose, the npm package
  fuzz        at least one fuzz target (fuzz/fuzz_targets/) is to run: the
              ones whose code changed (FUZZ_TARGETS below), every one when
              the fuzz crate, the lockfiles or the CI definition change
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.request

WORKFLOW_FILE = ".github/workflows/ci.yml"
# The CI definition: every group, the long ones as described above.
WORKFLOW = r"^\.github/(workflows/ci\.yml|actions/)|^scripts/ci-areas\.py$"
# Everything, the long groups included.
EVERYTHING = r"^\.gitattributes$"
LONG_GROUPS = ("ct", "long")
# The jobs of the long groups, and the jobs every group depends on.
LONG_JOBS = ("constant-time", "long-vectors")
SHARED_JOBS = ("changes", "ci")
# What the steps of LONG_JOBS run besides cargo: the scripts their `run:`
# lines name and what those start (the Valgrind image and its scripts in
# tools/ct-valgrind/ and crates/*/tools/ct-valgrind/), and the manual script
# of the longest runs. scripts/test_ci_areas.py checks that every script a
# `run:` line of those blocks names, and every path scripts/ct-valgrind.sh
# runs, is here.
LONG_JOB_FILES = [
    r"^scripts/ct-valgrind\.sh$",
    r"^scripts/check-no-division\.sh$",
    r"^scripts/deep-vectors\.sh$",
    r"^tools/ct-valgrind(/|$)",
    r"^crates/[^/]+/tools/ct-valgrind(/|$)",
]

# A negative lookahead: the path is not test data of `latticegate scan`.
SCAN_DATA_EXCEPT = r"^(?!crates/cli/tests/(scan-corpus|cyclonedx)/)"

# The paths of the primitives and of what they are built from.
PRIMITIVES = [
    r"^crates/(keccak|ct|ct-grind|dit|rng|mlkem|mldsa|slhdsa)/",
    r"^vectors/",
    r"^interop/",
    # The interop job's `backend` step tests the API of this crate with
    # each backend (decision record 0016).
    r"^crates/latticegate/(src/|Cargo\.toml$)",
    r"^tools/ct-valgrind/",
    r"^scripts/(ct-valgrind|check-no-division|fetch-vectors|interop|deep-vectors)\.sh$",
    r"^Cargo\.(toml|lock)$",
]

RULES = {
    "rust": [
        r"^crates/",
        # The adapter kit's cases as data, which the axum, actix-web and
        # tonic adapters' tests run.
        r"^vectors/adapter-cases/",
        r"^examples/axum/",
        r"^bindings/",
        r"^tools/backend-unification/",
        r"^tools/serde-json-unification/",
        r"^tools/seed-wiping/",
        # The TLS servers the tests of `latticegate scan tls` start.
        r"^tools/tls-test-servers/",
        r"^Cargo\.(toml|lock)$",
        r"^deny\.toml$",
        r"^docs/telemetry\.json$",
    ],
    "primitives": PRIMITIVES,
    "ct": PRIMITIVES,
    "long": [
        r"^crates/(keccak|ct|mlkem|slhdsa)/",
        r"^vectors/",
        r"^Cargo\.toml$",
    ],
    "js": [
        r"^packages/",
        r"^examples/",
        r"^bindings/",
        # Every crate but the test data of `latticegate scan` (its corpus and
        # the vendored CycloneDX schema), which only the rust jobs read.
        SCAN_DATA_EXCEPT + r"^crates/",
        # The AWS KMS recipe runs against the stand-in with both signers.
        r"^signers/",
        r"^tools/kms-stand-in/",
        r"^vectors/aws-kms/",
        r"^scripts/(publish-crates\.sh|record-aws-kms-vector\.mjs)$",
        r"^Cargo\.(toml|lock)$",
        r"^pnpm-(lock|workspace)\.yaml$",
        r"^docs/recipes/",
        r"^scripts/check-recipes\.mjs$",
        r"^scripts/build-exchange-presets\.py$",
        r"^site/start\.manifest\.ts$",
        r"^site/plugins/tested-sources\.ts$",
        r"^docs/telemetry\.(json|md)$",
        # The adapter kit's cases as data (js / package checks the export).
        r"^vectors/adapter-cases/",
        # The npm package embeds self-test vectors from these (decision record 0014).
        r"^vectors/(acvp/ML-(DSA|KEM)-|wycheproof/mlkem_|PINS\.txt$)",
    ],
    "site": [
        r"^site/",
        SCAN_DATA_EXCEPT + r".*\.md$",
        r"^llms(-full)?\.txt$",
        r"^Cargo\.toml$",
        r"^pnpm-(lock|workspace)\.yaml$",
        r"^crates/policy/profiles/",
        r"^crates/tower/examples/",
        r"^examples/axum/",
        r"^packages/latticegate/(package\.json|examples/)",
        r"^skills/",
    ],
    "go": [
        r"^go/",
        r"^vectors/adapter-cases/",
        r"^crates/policy/profiles/",
        r"^scripts/build-go-policy\.py$",
        r"^packages/latticegate/scripts/export-adapter-cases\.mjs$",
        r"^packages/latticegate/src/testing\.ts$",
        r"^interop/(go-tokens/|node/tokens\.mjs$|src/tokens\.rs$)",
        r"^scripts/interop\.sh$",
        r"^crates/(jose|mldsa)/src/",
        # go / interop runs the token step again with latticegate-jose on the
        # AWS-LC backend of latticegate (decision record 0016).
        r"^crates/latticegate/src/(aws_lc|sig)\.rs$",
        r"^docs/profiles\.md$",
        # The token interop has a Python side too (interop/python/tokens.py).
        r"^interop/python/",
        r"^bindings/python/(src/|python/|Cargo\.(toml|lock)$|pyproject\.toml$)",
    ],
    "py": [
        r"^bindings/python/",
        SCAN_DATA_EXCEPT + r"^crates/",
        r"^vectors/adapter-cases/",
        r"^interop/python/",
    ],
    # Every path here also turns on js, whose build the job downloads.
    "signers": [
        r"^signers/",
        r"^packages/(aws-kms|latticegate)/",
        r"^tools/kms-stand-in/",
        # Every crate latticegate-aws-kms builds (path dependencies of
        # latticegate-jose and latticegate, optional ones included) and the
        # workspace manifest they inherit from.
        r"^crates/(jose|latticegate|mldsa|mlkem|slhdsa|dit|keccak|ct|rng)/",
        r"^Cargo\.toml$",
        r"^bindings/wasm/",
        r"^pnpm-(lock|workspace)\.yaml$",
        r"^vectors/aws-kms/",
        r"^scripts/(publish-crates\.sh|record-aws-kms-vector\.mjs)$",
    ],
}


# Each fuzz target and the paths whose change runs it: the crates it drives
# (their sources and manifests), the crates those link, and the test data
# its fixtures and seed corpus are made from. A change to the fuzz crate
# itself or to a lockfile runs every target.
_ALL = [r"^fuzz/", r"^Cargo\.(toml|lock)$"]
_CORE = r"^crates/(keccak|ct|rng)/(src/|Cargo\.toml$)"
_MLDSA = r"^crates/mldsa/(src/|Cargo\.toml$)"
_MLKEM = r"^crates/mlkem/(src/|Cargo\.toml$)"
_SLHDSA = r"^crates/slhdsa/(src/|Cargo\.toml$)"
_LATTICEGATE = r"^crates/latticegate/(src/|Cargo\.toml$|tests/data/)"
_JOSE = r"^crates/jose/(src/|Cargo\.toml$|tests/vectors/)"
# The exchange cases, and the file that puts their tokens back, which the
# fuzz fixtures include.
_EXCHANGE_CASES = r"^crates/tower/tests/(exchange-cases/|exchange_support/resolve\.rs$)"
_TOWER = r"^crates/tower/(src/|Cargo\.toml$)"
_WYCHEPROOF = r"^vectors/wycheproof/"
FUZZ_TARGETS = {
    "jws": [*_ALL, _CORE, _MLDSA, _JOSE],
    "jwk": [*_ALL, _CORE, _MLDSA, _JOSE, _EXCHANGE_CASES],
    "json_parity": [*_ALL, _CORE, _MLDSA, _JOSE, _TOWER, _EXCHANGE_CASES],
    "mldsa": [*_ALL, _CORE, _MLDSA, _LATTICEGATE, _WYCHEPROOF],
    "mlkem": [*_ALL, _CORE, _MLKEM, _LATTICEGATE, _WYCHEPROOF],
    "slhdsa": [*_ALL, _CORE, _SLHDSA, r"^vectors/acvp/SLH-DSA-(keyGen|sigVer)-FIPS205/"],
    "pkix": [*_ALL, _CORE, _MLDSA, _MLKEM, _LATTICEGATE, _WYCHEPROOF],
    "bearer": [*_ALL, _CORE, _MLDSA, _JOSE, _TOWER, _EXCHANGE_CASES],
    "exchange": [*_ALL, _CORE, _MLDSA, _JOSE, _TOWER, _EXCHANGE_CASES],
    "policy": [*_ALL, r"^crates/policy/(src/|Cargo\.toml$|profiles/|data/|tests/common/)"],
}

# The jobs of each group, by their ids in ci.yml (the gate reads `needs` by
# id), and how their names start.
JOBS = {
    "rust": (("rust-lint", "rust-test", "rust-msrv", "rust-deny"), ("rust / ",)),
    "primitives": (
        ("no-std", "vectors", "slhdsa", "interop"),
        (
            "assurance / no_std builds",
            "assurance / vectors match upstream",
            "assurance / SLH-DSA surface",
            "assurance / interop",
        ),
    ),
    "ct": (("constant-time",), ("assurance / constant-time (",)),
    "long": (("long-vectors",), ("assurance / long vectors",)),
    "fuzz": (("fuzz", "fuzz-planted"), ("assurance / fuzz",)),
    "js": (
        (
            "js-build",
            "js-package",
            "js-cli",
            "js-planted-bugs",
            "js-example",
            "js-exchange-parity",
            "js-recipes-mcp",
            "js-starter",
        ),
        ("js / ",),
    ),
    "site": (("site",), ("site",)),
    "go": (("go-lint", "go-test", "go-fuzz", "go-interop"), ("go / ",)),
    "py": (("py-lint", "py-test", "py-build"), ("py / ",)),
    # One job of 3.7 minutes: not split.
    "signers": (("signers",), ("signers / ",)),
}
# Jobs outside the groups: they run on every event, or on a schedule only.
OTHER_JOBS = ("changes", "docs", "sign-off", "constant-time-slow", "ci")

FULL_LABEL = "ci:full"


def shown(text: object) -> str:
    """Text from the event or the repository, as the summary may show it."""
    return re.sub(r"[^A-Za-z0-9._/-]", "_", str(text))[:200]


# ------------------------------------------------- the CI-definition rule


class Sections:
    """ci.yml split into the blocks of its jobs and the lines no job holds."""

    def __init__(self, other: list[str], jobs: dict[str, list[str]]):
        self.other, self.jobs = other, jobs


def sections(text: str) -> Sections | None:
    """The blocks of the jobs of a workflow, read from its text; None for a
    layout this reading does not know (no `jobs:` line, a job id twice)."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if re.match(r"^jobs:\s*(#.*)?$", line)), None)
    if start is None:
        return None
    other, jobs = lines[: start + 1], {}
    current: str | None = None
    gap: list[str] = []  # blank lines, and comment lines indented less than a job's contents
    ended = False  # a top-level key after `jobs:`: the rest is not in any job
    for line in lines[start + 1 :]:
        if ended:
            other.append(line)
            continue
        indent = len(line) - len(line.lstrip(" "))
        key = re.match(r"^  ([A-Za-z0-9_-]+):\s*(#.*)?$", line)
        if key:
            if key.group(1) in jobs:
                return None
            if current is not None:
                jobs[current] += gap  # the lines between two jobs count for both
            current = key.group(1)
            jobs[current] = [*gap, line]
            gap = []
        elif not line.strip() or (line.lstrip().startswith("#") and indent < 3):
            gap.append(line)
        elif indent >= 3 and current is not None:
            jobs[current] += [*gap, line]
            gap = []
        else:
            # A top-level key, or a line at the level of the job ids that is
            # not one: no job holds it, nor what follows it.
            if current is not None:
                jobs[current] += gap
            other += [*gap, line]
            gap, current = [], None
            ended = indent == 0
    if current is not None:
        jobs[current] += gap
    other += gap
    return Sections(other, jobs)


def long_untouched(paths: list[str], workflows: tuple[str | None, str | None] | None) -> tuple[bool, str]:
    """Whether a change of the CI definition leaves the long groups' jobs as
    they were (see the module documentation), and why not."""
    if any(path.startswith(".github/actions/") for path in paths):
        return False, "a local action changed"
    for path in paths:
        if any(re.search(rule, path) for rule in LONG_JOB_FILES):
            return False, f"{shown(path)}, which the long jobs run, changed"
    if WORKFLOW_FILE not in paths:
        return True, "ci.yml did not change"
    if workflows is None or None in workflows:
        return False, "the two versions of ci.yml cannot be compared"
    old, new = (sections(text) for text in workflows)
    if old is None or new is None:
        return False, "ci.yml has a layout this rule does not read"
    if old.other != new.other:
        return False, "ci.yml changed outside the blocks of its jobs"
    if set(old.jobs) != set(new.jobs):
        return False, "jobs were added, removed or renamed"
    for job in (*LONG_JOBS, *SHARED_JOBS):
        if job not in new.jobs or old.jobs[job] != new.jobs[job]:
            return False, f"job {job} changed"
    return True, f"ci.yml changed in the blocks of other jobs than {', '.join((*LONG_JOBS, *SHARED_JOBS))}"


def select(
    paths: list[str], workflows: tuple[str | None, str | None] | None = None
) -> tuple[dict[str, bool], list[str], dict[str, str]]:
    """The groups and fuzz targets a change to `paths` needs, and why each
    group runs. `workflows` is the text of ci.yml before and after, when known."""
    everything = any(re.search(EVERYTHING, path) for path in paths)
    workflow = any(re.search(WORKFLOW, path) for path in paths)
    untouched, why = long_untouched(paths, workflows) if workflow and not everything else (True, "")
    result, reasons = {}, {}
    for group, rules in RULES.items():
        if everything:
            result[group], reasons[group] = True, ".gitattributes changed: everything runs"
        elif any(re.search(rule, path) for rule in rules for path in paths):
            result[group], reasons[group] = True, "its files changed"
        elif workflow and (group not in LONG_GROUPS or not untouched):
            result[group] = True
            reasons[group] = f"the CI definition changed ({why})" if group in LONG_GROUPS else "the CI definition changed"
        elif workflow:
            result[group], reasons[group] = False, f"left out: {why}"
        else:
            result[group], reasons[group] = False, "not touched"
    targets = [
        target
        for target, rules in FUZZ_TARGETS.items()
        if everything or workflow or any(re.search(rule, path) for rule in rules for path in paths)
    ]
    result["fuzz"] = bool(targets)
    reasons["fuzz"] = f"targets: {', '.join(targets)}" if targets else "not touched"
    return result, targets, reasons


def outputs(result: dict[str, bool], targets: list[str]) -> list[str]:
    """$GITHUB_OUTPUT lines: fixed words only."""
    lines = [f"{group}={'true' if result[group] else 'false'}" for group in RULES]
    lines.append(f"fuzz={'true' if targets else 'false'}")
    lines.append(f"fuzz_targets={' '.join(target for target in FUZZ_TARGETS if target in targets)}")
    return lines


# ----------------------------------------------------------------- CI run


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-c", "core.quotePath=false", *args], capture_output=True, text=True)


def changed_paths(old: str, new: str) -> list[str]:
    # --no-renames: a renamed file counts at both paths.
    done = git("diff", "--no-renames", "--name-only", "-z", old, new)
    done.check_returncode()
    return [path for path in done.stdout.split("\0") if path]


def file_at(rev: str, path: str) -> str | None:
    done = git("show", f"{rev}:{path}")
    return done.stdout if done.returncode == 0 else None


def pull_request_labels(api: str, repository: str, number: int, token: str) -> set[str]:
    """The labels the pull request has now (permission `pull-requests: read`)."""
    request = urllib.request.Request(
        f"{api.rstrip('/')}/repos/{repository}/pulls/{number}",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "latticegate-ci-areas",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return {label["name"] for label in json.loads(response.read(1 << 22))["labels"]}


EVENTS = {"push": "a push", "schedule": "the weekly run", "workflow_dispatch": "a run started by hand"}


def decide(env: dict) -> tuple[dict[str, bool], list[str], dict[str, str], str]:
    """What this run of the workflow checks: (groups, fuzz targets, reasons, headline)."""
    everything = ({**{group: True for group in RULES}, "fuzz": True}, list(FUZZ_TARGETS))
    event_name = env["GITHUB_EVENT_NAME"]
    if event_name != "pull_request":
        why = f"everything: {EVENTS.get(event_name, 'event ' + shown(event_name))}"
        return *everything, {group: why for group in [*RULES, "fuzz"]}, why[0].upper() + why[1:] + "."
    with open(env["GITHUB_EVENT_PATH"], encoding="utf-8") as file:
        number = int(json.load(file)["pull_request"]["number"])
    try:
        labels = pull_request_labels(env.get("GITHUB_API_URL", "https://api.github.com"), env["GITHUB_REPOSITORY"], number, env.get("GITHUB_TOKEN", ""))
    except Exception as error:  # noqa: BLE001 - the label may be set: run everything
        why = f"everything: the labels of the pull request could not be read ({type(error).__name__})"
        return *everything, {group: why for group in [*RULES, "fuzz"]}, why[0].upper() + why[1:] + "."
    if FULL_LABEL in labels:
        why = f"everything: the pull request has the label {FULL_LABEL}"
        return *everything, {group: why for group in [*RULES, "fuzz"]}, why[0].upper() + why[1:] + "."
    # The checkout is the merge of the pull request into its base: HEAD^1 is the base.
    paths = changed_paths("HEAD^1", "HEAD")
    result, targets, reasons = select(paths, (file_at("HEAD^1", WORKFLOW_FILE), file_at("HEAD", WORKFLOW_FILE)))
    return result, targets, reasons, f"Pull request #{number}: the groups of its whole diff ({len(paths)} files)."


def summary(result: dict[str, bool], reasons: dict[str, str], headline: str) -> str:
    lines = ["### What this run checks", "", headline, "", "| Group | Runs | Why |", "| --- | --- | --- |"]
    for group in [*RULES, "fuzz"]:
        lines.append(f"| {group} | {'**yes**' if result[group] else 'no'} | {reasons[group]} |")
    lines += ["", f"The label `{FULL_LABEL}` checks everything; see CONTRIBUTING.md, \"What CI runs\".", ""]
    return "\n".join(lines)


def github() -> int:
    env = dict(os.environ)
    result, targets, reasons, headline = decide(env)
    lines = outputs(result, targets)
    print("\n".join(lines))
    for variable, text in (("GITHUB_OUTPUT", "\n".join(lines) + "\n"), ("GITHUB_STEP_SUMMARY", summary(result, reasons, headline))):
        if env.get(variable):
            with open(env[variable], "a", encoding="utf-8") as file:
                file.write(text)
    return 0


# ------------------------------------------------------------------- gate


def gate(needs: dict) -> list[str]:
    """What keeps `ci` from passing, given `toJSON(needs)`; empty when it passes."""
    group_by_job = {job: group for group, (ids, _) in JOBS.items() for job in ids}
    selected = (needs.get("changes") or {}).get("outputs") or {}
    problems = []
    for job, info in sorted(needs.items()):
        result = info.get("result")
        group = group_by_job.get(job)
        if group is None and job not in OTHER_JOBS:
            problems.append(f"{shown(job)} belongs to no group in scripts/ci-areas.py")
        elif result in ("failure", "cancelled"):
            problems.append(f"{shown(job)}: {shown(result)}")
        elif job == "changes" and result != "success":
            problems.append(f"changes: {shown(result)}")
        elif group is not None and selected.get(group) == "true" and result != "success":
            problems.append(f"{shown(job)}: {shown(result)}, though its group {group} was selected")
        elif result not in ("success", "skipped"):
            problems.append(f"{shown(job)}: {shown(result)}")
    problems += [f"the gate does not wait for {job}" for job in group_by_job if job not in needs]
    return problems


# ------------------------------------------------------------------- main


def main(argv: list[str]) -> int:
    if argv == ["--all"]:
        print("\n".join(outputs({group: True for group in RULES}, list(FUZZ_TARGETS))))
    elif not argv:
        paths = [line.strip() for line in sys.stdin if line.strip()]
        result, targets, _ = select(paths)
        print("\n".join(outputs(result, targets)))
    elif argv == ["--github"]:
        return github()
    elif argv == ["--gate"]:
        needs = json.loads(os.environ["NEEDS"])
        for job, info in sorted(needs.items()):
            print(f"{shown(info.get('result', '')):10} {shown(job)}")
        problems = gate(needs)
        for problem in problems:
            print(f"not green: {problem}", file=sys.stderr)
        return 1 if problems else 0
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
