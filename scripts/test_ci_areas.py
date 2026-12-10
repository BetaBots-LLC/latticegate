#!/usr/bin/env python3
"""Tests of scripts/ci-areas.py: the rules, the rule for changes of the CI
definition, the label, what --github prints, the gate, and the agreement of
the script with .github/workflows/ci.yml.

    python3 scripts/test_ci_areas.py      # standard library only; git for a few tests

scripts/check-ci-workflow.mjs checks the workflow itself with a YAML parser.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("ci_areas", ROOT / "scripts" / "ci-areas.py")
ci = importlib.util.module_from_spec(_spec)
sys.modules["ci_areas"] = ci
_spec.loader.exec_module(ci)

WORKFLOW = ".github/workflows/ci.yml"
GROUPS = list(ci.RULES)
ALL_BUT_LONG = set(GROUPS) - {"ct", "long"}

WORKFLOW_V1 = """\
name: ci
# What runs when (a comment)
on:
  pull_request:
env:
  RUST_VERSION: "1.96.0"
jobs:
  changes:
    name: changes
    outputs:
      ct: ${{ steps.areas.outputs.ct }}
  docs:
    name: docs
    steps:
      - run: python3 scripts/check-links.py

  # ---------------------------------------------------------- assurance

  # SLH-DSA is slow under Valgrind.
  constant-time:
    name: assurance / constant-time (${{ matrix.os }})
    steps:
      - run: scripts/ct-valgrind.sh slhdsa

  long-vectors:
    name: assurance / long vectors
    steps:
      - run: cargo test -p latticegate-mlkem --release --locked --test accumulated -- --ignored

  # The Python wheels.
  py-build:
    name: py / Linux wheels and sdist, tested without Rust
    steps:
      - uses: PyO3/maturin-action@v1
        with:
          args: --release --locked --compatibility pypi --out dist

  # The site.
  site:
    name: site
    steps:
      - run: pnpm --filter latticegate-site test
  ci:
    name: ci
    needs: [changes, docs, constant-time, long-vectors, py-build, site]
"""


def edit(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, old
    return text.replace(old, new)


def groups_of(paths, workflows=(WORKFLOW_V1, WORKFLOW_V1)):
    result, _, _ = ci.select(paths, workflows)
    return {group for group in GROUPS if result[group]}


def edited(new_text):
    """The groups of a change to ci.yml alone, from WORKFLOW_V1 to `new_text`."""
    return groups_of([WORKFLOW], (WORKFLOW_V1, new_text))


# ------------------------------------------------------------------ rules


class Rules(unittest.TestCase):
    def test_documentation_alone_runs_the_site_only(self):
        result, fuzz, reasons = ci.select(["docs/fuzzing.md"])
        self.assertEqual({g for g in GROUPS if result[g]}, {"site"})
        self.assertEqual((fuzz, reasons["site"], reasons["rust"]), ([], "its files changed", "not touched"))

    def test_a_primitive_runs_the_long_groups(self):
        result, fuzz, _ = ci.select(["crates/mlkem/src/lib.rs"])
        self.assertTrue(result["ct"] and result["long"] and result["primitives"] and result["rust"])
        self.assertEqual(fuzz, ["mlkem", "pkix"])

    def test_gitattributes_runs_everything(self):
        result, fuzz, _ = ci.select([".gitattributes"], (WORKFLOW_V1, WORKFLOW_V1))
        self.assertTrue(all(result.values()))
        self.assertEqual(fuzz, list(ci.FUZZ_TARGETS))

    def test_all_is_unchanged_in_meaning(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ci.main(["--all"]), 0)
        lines = out.getvalue().splitlines()
        self.assertEqual(lines[:-1], [f"{group}=true" for group in [*GROUPS, "fuzz"]])
        self.assertEqual(lines[-1], "fuzz_targets=" + " ".join(ci.FUZZ_TARGETS))

    def test_standard_input(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), unittest.mock.patch("sys.stdin", io.StringIO("go/x.go\n")):
            ci.main([])
        self.assertIn("go=true", out.getvalue().splitlines())
        self.assertIn("rust=false", out.getvalue().splitlines())


# ------------------------------------------- changes of the CI definition


class WorkflowEdits(unittest.TestCase):
    def test_an_edit_inside_another_jobs_block_leaves_the_long_groups_out(self):
        new = edit(WORKFLOW_V1, "          args:", "          target: x86_64\n          args:")
        self.assertEqual(edited(new), ALL_BUT_LONG)
        _, targets, reasons = ci.select([WORKFLOW], (WORKFLOW_V1, new))
        self.assertEqual(targets, list(ci.FUZZ_TARGETS))
        self.assertTrue(reasons["ct"].startswith("left out: ci.yml changed in the blocks of other jobs"))

    def test_a_comment_between_two_other_jobs_leaves_them_out(self):
        self.assertEqual(edited(edit(WORKFLOW_V1, "  # The site.", "  # The website.")), ALL_BUT_LONG)

    def test_the_script_alone_leaves_them_out(self):
        self.assertEqual(groups_of(["scripts/ci-areas.py"]), ALL_BUT_LONG)

    def test_everything_else_runs_them(self):
        cases = {
            "the preamble": edit(WORKFLOW_V1, 'RUST_VERSION: "1.96.0"', 'RUST_VERSION: "1.97.0"'),
            "a comment in the preamble": edit(WORKFLOW_V1, "(a comment)", "(another comment)"),
            "a new job": edit(WORKFLOW_V1, "  ci:\n", "  new-job:\n    name: new\n  ci:\n"),
            "a removed job": edit(WORKFLOW_V1, "  docs:\n    name: docs\n    steps:\n      - run: python3 scripts/check-links.py\n", ""),
            "a renamed job": edit(WORKFLOW_V1, "  py-build:", "  py-wheels:"),
            "the constant-time job": edit(WORKFLOW_V1, "ct-valgrind.sh slhdsa", "ct-valgrind.sh mldsa"),
            "the long-vectors job": edit(WORKFLOW_V1, "-- --ignored", "-- --ignored --exact x"),
            "a comment just before a long job": edit(WORKFLOW_V1, "# SLH-DSA is slow", "# SLH-DSA is very slow"),
            "a blank line just after a long job": edit(WORKFLOW_V1, "--ignored\n\n", "--ignored\n\n\n"),
            "the selection job": edit(WORKFLOW_V1, "      ct: ${{ steps.areas.outputs.ct }}\n", ""),
            "the gate job": edit(WORKFLOW_V1, "constant-time, long-vectors, ", ""),
            "a top-level key after the jobs": WORKFLOW_V1 + "defaults:\n  run:\n    shell: bash\n",
            "a line at the level of the jobs that is not one": edit(WORKFLOW_V1, "  site:\n", "  site: &site\n"),
            "a layout without a jobs line": WORKFLOW_V1.replace("jobs:\n", "jobs: # all\n  # \n").replace("jobs: # all", "jobz:"),
            "a job id twice": WORKFLOW_V1 + "  docs:\n    name: docs again\n",
        }
        for what, new in cases.items():
            with self.subTest(what):
                self.assertNotEqual(new, WORKFLOW_V1)
                self.assertEqual(edited(new), set(GROUPS))

    def test_a_script_of_the_long_jobs_runs_them(self):
        for path in (
            "scripts/ct-valgrind.sh",
            "scripts/check-no-division.sh",
            "scripts/deep-vectors.sh",
            "tools/ct-valgrind/Dockerfile",
            "crates/mldsa/tools/ct-valgrind/run-in-container.sh",
        ):
            with self.subTest(path):
                self.assertEqual(groups_of(["scripts/ci-areas.py", path]) >= {"ct", "long"}, True)

    def test_a_local_action_runs_them(self):
        self.assertEqual(groups_of([".github/actions/setup-js/action.yml"]), set(GROUPS))

    def test_unknown_versions_of_ci_yml_run_them(self):
        self.assertEqual(groups_of([WORKFLOW], None), set(GROUPS))
        self.assertEqual(groups_of([WORKFLOW], (None, WORKFLOW_V1)), set(GROUPS))

    def test_their_own_paths_still_run_them(self):
        new = edit(WORKFLOW_V1, "          args:", "          target: x86_64\n          args:")
        self.assertEqual(groups_of([WORKFLOW, "crates/mlkem/src/lib.rs"], (WORKFLOW_V1, new)), set(GROUPS))

    # The three cases of the week of 2026-12-08: a Python-test fix (with an
    # edit of the py-build job, run 71), a shell-script fix (run 72), and the
    # run after one whose Rust jobs were cancelled (run 72 again). Each run
    # checks the groups of its pull request's whole diff, whatever the push;
    # both pull requests changed the primitives, so the long groups run too.
    # The paths are some of the real ones, one per group they turned on.
    WAVE_7 = ["AGENTS.md", "Cargo.lock", "bindings/python/.gitignore", "bindings/python/Cargo.lock", "vectors/README.md", WORKFLOW]
    WAVE_8 = ["AGENTS.md", "bindings/python/README.md", "bindings/python/python/latticegate/django.py", "crates/latticegate/src/error.rs", "crates/slhdsa/CONFORMANCE.md"]

    def test_regression_runs_70_to_72_and_76_to_77(self):
        new = edit(WORKFLOW_V1, "          args:", "          target: x86_64\n          args:")
        for name, paths in (("wave 7", self.WAVE_7), ("wave 8", self.WAVE_8)):
            with self.subTest(name):
                self.assertEqual(groups_of(paths, (WORKFLOW_V1, new)), set(GROUPS))

    def test_regression_a_pull_request_of_ci_and_python_only(self):
        # Had run 71's push been the whole pull request: no primitive, and ci.yml
        # changed in py-build only, so the long groups stay out.
        new = edit(WORKFLOW_V1, "          args:", "          target: x86_64\n          args:")
        paths = [WORKFLOW, "bindings/python/tests/test_hardening.py", "bindings/python/scripts/wheel-from-sdist.sh"]
        self.assertEqual(groups_of(paths, (WORKFLOW_V1, new)), ALL_BUT_LONG)


def run_values(block: list[str]) -> list[str]:
    """The `run:` values of a job's block: inline, or the lines indented under `run: |` or `run: >-`."""
    values, under = [], None
    for line in block:
        indent = len(line) - len(line.lstrip(" "))
        if under is not None and (not line.strip() or indent > under):
            values[-1] += "\n" + line.strip()
            continue
        under = None
        key = re.match(r"^(\s*)(?:- )?run:\s*(.*)$", line)
        if key:
            values.append("" if key.group(2) in ("|", ">-", ">", "|-") else key.group(2))
            under = len(key.group(1)) + (2 if line.lstrip().startswith("- ") else 0) if key.group(2) in ("|", ">-", ">", "|-") else None
    return values


class Sections(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / WORKFLOW).read_text()
        self.sections = ci.sections(self.text)

    def test_every_job_of_the_real_workflow_has_a_block(self):
        ids = re.findall(r"^  ([A-Za-z0-9_-]+):\s*$", self.text.split("\njobs:\n", 1)[1], re.M)
        self.assertEqual(list(self.sections.jobs), ids)
        for job in (*ci.LONG_JOBS, *ci.SHARED_JOBS):
            self.assertIn(job, self.sections.jobs)
        # The lines outside the jobs are the preamble and `jobs:` only.
        self.assertEqual(self.sections.other[-1], "jobs:")

    def test_every_file_the_long_jobs_run_is_listed(self):
        names = []
        for job in ci.LONG_JOBS:
            for command in run_values(self.sections.jobs[job]):
                names += re.findall(r"(?<![\w/.-])((?:scripts|tools|crates)/[\w./-]*[\w/])", command)
        script = (ROOT / "scripts/ct-valgrind.sh").read_text()
        names += re.findall(r'(?:/work/|\$root/)((?:scripts|tools|crates)/[\w./-]+)', script)
        self.assertIn("scripts/ct-valgrind.sh", names)
        self.assertIn("crates/slhdsa/tools/ct-valgrind/run-in-container.sh", names)
        for name in names:
            with self.subTest(name):
                self.assertTrue(any(re.search(rule, name) for rule in ci.LONG_JOB_FILES), name)


# ---------------------------------------------------------------- --github


def run_git(cwd, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    command = ["git", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args]
    return subprocess.run(command, cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


class GitHubMode(unittest.TestCase):
    """--github on a merge commit, as the workflow checks it out."""

    HOSTILE = "go/x\n::add-mask::true\n.go"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        run_git(self.dir, "init", "-q")
        (self.dir / ".github/workflows").mkdir(parents=True)
        (self.dir / WORKFLOW).write_text(WORKFLOW_V1)
        (self.dir / "README.md").write_text("x\n")
        run_git(self.dir, "add", ".")
        run_git(self.dir, "commit", "-q", "-m", "base")
        self.base = run_git(self.dir, "rev-parse", "HEAD")
        run_git(self.dir, "checkout", "-q", "-b", "feature")
        (self.dir / "go").mkdir()
        (self.dir / self.HOSTILE).write_text("package x\n")  # a path with newlines, as a pull request may add
        (self.dir / WORKFLOW).write_text(edit(WORKFLOW_V1, "          args:", "          target: x86_64\n          args:"))
        run_git(self.dir, "add", ".")
        run_git(self.dir, "commit", "-q", "-m", "change")
        head = run_git(self.dir, "rev-parse", "HEAD")
        run_git(self.dir, "checkout", "-q", "--detach", self.base)
        run_git(self.dir, "merge", "-q", "--no-ff", "-m", "merge", head)

    def tearDown(self):
        self.tmp.cleanup()

    def run_github(self, event_name="pull_request", labels=(), fail=False):
        event = self.dir / "event.json"
        event.write_text(json.dumps({"pull_request": {"number": 74, "head": {"ref": "x\n::add-mask::true"}}}))
        for name in ("output", "summary"):
            (self.dir / name).write_text("")
        env = {
            "GITHUB_EVENT_NAME": event_name,
            "GITHUB_EVENT_PATH": str(event),
            "GITHUB_REPOSITORY": "BetaBots-LLC/latticegate",
            "GITHUB_OUTPUT": str(self.dir / "output"),
            "GITHUB_STEP_SUMMARY": str(self.dir / "summary"),
            "GITHUB_TOKEN": "t",
        }

        def read_labels(api, repository, number, token):
            self.assertEqual((repository, number, token), ("BetaBots-LLC/latticegate", 74, "t"))
            if fail:
                raise OSError("HTTP Error 502: Bad Gateway")
            return set(labels)

        out, cwd = io.StringIO(), os.getcwd()
        try:
            os.chdir(self.dir)
            with unittest.mock.patch.dict(os.environ, env), unittest.mock.patch.object(ci, "pull_request_labels", read_labels):
                with contextlib.redirect_stdout(out):
                    self.assertEqual(ci.main(["--github"]), 0)
        finally:
            os.chdir(cwd)
        return out.getvalue(), (self.dir / "output").read_text(), (self.dir / "summary").read_text()

    def assertFixedWords(self, stdout, output):
        self.assertEqual(stdout, output)
        for line in stdout.splitlines():
            self.assertRegex(line, r"^([a-z]+=(true|false)|fuzz_targets=[a-z_ ]*)$")

    def test_the_whole_diff_and_fixed_words_only(self):
        stdout, output, summary = self.run_github()
        self.assertFixedWords(stdout, output)
        self.assertIn("go=true", output.splitlines())
        self.assertIn("ct=false", output.splitlines())  # ci.yml changed in py-build only
        self.assertIn("py=true", output.splitlines())  # the CI definition changed
        self.assertNotIn("::", summary)
        self.assertIn("Pull request #74: the groups of its whole diff (2 files).", summary)

    def test_the_label_read_when_the_run_starts(self):
        stdout, output, summary = self.run_github(labels=("documentation", "ci:full"))
        self.assertFixedWords(stdout, output)
        self.assertNotIn("=false", output)
        self.assertIn("the pull request has the label ci:full", summary)

    def test_labels_that_cannot_be_read_run_everything(self):
        _, output, summary = self.run_github(fail=True)
        self.assertNotIn("=false", output)
        self.assertIn("could not be read (OSError)", summary)

    def test_pushes_to_main_weekly_and_by_hand_run_everything(self):
        for name in ("push", "schedule", "workflow_dispatch"):
            with self.subTest(name):
                stdout, output, _ = self.run_github(event_name=name)
                self.assertFixedWords(stdout, output)
                self.assertNotIn("=false", output)

    def test_a_shown_text_is_reduced(self):
        self.assertEqual(ci.shown("x\n::add-mask::true `y`"), "x___add-mask__true__y_")


# ------------------------------------------------------------------- gate


def needs(selected, results=None):
    out = {"changes": {"result": "success", "outputs": {g: ("true" if g in selected else "false") for g in [*GROUPS, "fuzz"]}}}
    for job in ("docs", "sign-off", "constant-time-slow"):
        out[job] = {"result": "success" if job != "constant-time-slow" else "skipped"}
    for group, (ids, _) in ci.JOBS.items():
        for job in ids:
            out[job] = {"result": "success" if group in selected else "skipped"}
    for job, result in (results or {}).items():
        out[job]["result"] = result
    return out


class Gate(unittest.TestCase):
    def test_skipped_groups_that_were_not_selected_pass(self):
        self.assertEqual(ci.gate(needs({"go"})), [])

    def test_a_selected_job_that_was_skipped_fails(self):
        self.assertEqual(ci.gate(needs({"go"}, {"go-fuzz": "skipped"})), ["go-fuzz: skipped, though its group go was selected"])

    def test_failed_or_cancelled_fails(self):
        self.assertEqual(ci.gate(needs({"go"}, {"go-test": "cancelled"})), ["go-test: cancelled"])
        self.assertEqual(ci.gate(needs(set(), {"docs": "failure"})), ["docs: failure"])

    def test_the_changes_job_must_succeed(self):
        self.assertEqual(ci.gate(needs(set(), {"changes": "skipped"})), ["changes: skipped"])

    def test_every_job_is_mapped_and_awaited(self):
        extra = needs({"go"})
        extra["new-job"] = {"result": "success"}
        del extra["py-build"]
        self.assertEqual(ci.gate(extra), ["new-job belongs to no group in scripts/ci-areas.py", "the gate does not wait for py-build"])


# ------------------------------------------- agreement with the workflow


class Workflow(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / WORKFLOW).read_text()
        self.sections = ci.sections(self.text)

    def test_every_job_belongs_to_one_group_and_its_name_says_so(self):
        group_by_job = {job: group for group, (ids, _) in ci.JOBS.items() for job in ids}
        for job, block in self.sections.jobs.items():
            with self.subTest(job):
                name = next(line for line in block if line.startswith("    name: "))[len("    name: ") :]
                literal = name.split("${{")[0]
                matching = [group for group, (_, prefixes) in ci.JOBS.items() if literal.startswith(prefixes)]
                if job in ci.OTHER_JOBS:
                    self.assertNotIn(job, group_by_job)
                    self.assertEqual(matching, [], f"{name!r} looks like a job of {matching}")
                else:
                    self.assertIn(job, group_by_job)
                    self.assertEqual(matching, [group_by_job[job]], name)
        self.assertEqual(set(group_by_job) | set(ci.OTHER_JOBS), set(self.sections.jobs))


if __name__ == "__main__":
    unittest.main()
