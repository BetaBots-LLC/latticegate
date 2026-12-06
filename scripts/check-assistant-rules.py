#!/usr/bin/env python3
"""Checks that the instructions latticegate gives AI assistants stay in step:

- the AGENTS.md / CLAUDE.md block shown in docs/ai-assistants.md equals
  skills/agents-snippet.md;
- the agent skill, the Cursor rule, the snippet and the MCP server's
  instructions each state the core rules (what not to claim, await, the
  required verifier options, the default algorithm, the forgery codes,
  private keys, cookies) and the rules of the auth kit (await createIssuer,
  the middleware instead of jwt.verify per handler, typ at+jwt, the status
  codes 400/401/403/503 that never say why, onError), what the issuer sets
  itself (one issuer per API, AccessTokenIssuer in Rust, a refused token is
  fixed at the issuer), typed claims (a Standard Schema,
  ERR_JWT_CLAIMS_REJECTED) and the test issuer (tests only, verifiers built
  from authenticatorOptions(), ERR_JWT_TEST_TOKEN elsewhere);
- the skill and the Cursor rule have the frontmatter their tools need.

Usage: python3 scripts/check-assistant-rules.py   (exit status 1 on any problem)
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SOURCES = {
    "skills/latticegate/SKILL.md": None,
    "skills/cursor/latticegate.mdc": None,
    "skills/agents-snippet.md": None,
    "packages/mcp/src/server.ts": "INSTRUCTIONS",
}

# (what, pattern): every source must match every pattern (case-insensitive).
RULES = [
    ("says it is unaudited", r"unaudited"),
    ("says not to claim CNSA 2.0 compliance", r"CNSA 2\.0 compliant"),
    ("says not to claim FIPS validation", r"FIPS valid"),
    ("says to await", r"\bawait\b"),
    ("names the required verifier options", r"algorithms.{0,40}issuer.{0,40}audience"),
    ("names the default algorithm", r"ML-DSA-65"),
    ("names the forgery codes", r"ERR_JWT_SIGNATURE_INVALID.{0,20}ERR_SIGNATURE_INVALID"),
    ("keeps private keys out of code and chat", r"private key"),
    ("keeps tokens out of cookies", r"cookie"),
    # The auth kit (ADR 0005).
    ("says createIssuer and fetching are awaited too", r"fetching,? (and )?`?createIssuer"),
    ("names the middleware for TypeScript", r"requireAuth"),
    ("names the middleware for Rust", r"AuthLayer"),
    ("says not to call jwt.verify in each handler", r"jwt\.verify`? in each handler"),
    ("says access tokens carry typ at+jwt", r"at\+jwt"),
    ("says plain jwt.sign needs type at+jwt", r"\{ ?type: \"at\+jwt\" ?\}"),
    ("gives the middleware's status codes", r"400.{0,60}401.{0,80}403.{0,60}503"),
    ("says responses never say why", r"never says? why"),
    ("says the reason goes to onError", r"onError"),
    # Issuing: the issuer owns the claims that decide where and how long a token is valid.
    ("says the issuer sets iss, aud, iat, exp and jti itself", r"\biss\W+aud\W+iat\W+exp\W+(and\W+)?jti\W+itself"),
    ("says one issuer serves one API", r"one issuer per API"),
    ("names the Rust issuer", r"AccessTokenIssuer"),
    ("says a refused token is fixed at the issuer, not by widening the verifier", r"fixed at the issuer"),
    # Typed claims.
    ("says required claims are described with a Standard Schema", r"Standard Schema"),
    ("names the code of a token the claims schema refuses", r"ERR_JWT_CLAIMS_REJECTED"),
    # latticegate/testing.
    ("says the test issuer is for tests only", r"createTestIssuer.{0,80}\btests only\b"),
    ("says to build the verifier under test from authenticatorOptions", r"authenticatorOptions\(\)"),
    ("says every other verifier refuses test tokens", r"ERR_JWT_TEST_TOKEN"),
]


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as handle:
        return handle.read()


def text_of(path, constant):
    text = read(path)
    if constant is None:
        return text
    match = re.search(r"export const " + constant + r" = `(.*?)`;", text, re.S)
    if not match:
        raise SystemExit(f"{path}: no `export const {constant} = `...`;` found")
    return match.group(1)


def frontmatter(text):
    match = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    return match.group(1) if match else None


def main():
    problems = []
    for path, constant in SOURCES.items():
        text = re.sub(r"\s+", " ", text_of(path, constant))
        for what, pattern in RULES:
            if not re.search(pattern, text, re.I):
                problems.append(f"{path}: does not state the rule that {what} (pattern {pattern!r})")

    skill = frontmatter(read("skills/latticegate/SKILL.md"))
    if skill is None or not re.search(r"^name: \S", skill, re.M) or not re.search(r"^description: \S", skill, re.M):
        problems.append("skills/latticegate/SKILL.md: frontmatter needs name and description")
    rule = frontmatter(read("skills/cursor/latticegate.mdc"))
    if rule is None or not re.search(r"^description: \S", rule, re.M) or not re.search(r"^alwaysApply: (true|false)$", rule, re.M):
        problems.append("skills/cursor/latticegate.mdc: frontmatter needs description and alwaysApply")

    page = read("docs/ai-assistants.md")
    shown = re.search(r"<!-- agents-snippet:start -->\n```markdown\n(.*?)```\n<!-- agents-snippet:end -->", page, re.S)
    snippet = re.sub(r"^<!--.*?-->\n\n", "", read("skills/agents-snippet.md"), flags=re.S)
    if not shown:
        problems.append("docs/ai-assistants.md: no ```markdown block between the agents-snippet markers")
    elif shown.group(1) != snippet:
        problems.append("docs/ai-assistants.md: the AGENTS.md block differs from skills/agents-snippet.md; copy the file's text into the page")

    for problem in problems:
        print(problem)
    print(f"{len(SOURCES)} instruction sources checked against {len(RULES)} rules, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
