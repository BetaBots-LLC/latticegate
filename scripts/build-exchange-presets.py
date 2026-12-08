#!/usr/bin/env python3
"""Generates packages/latticegate/src/exchange-presets.ts from
crates/tower/src/exchange/presets.json, the one source of truth for the
identity-provider presets of the token exchange.

The Rust crate latticegate-tower embeds the JSON and interprets it
(src/exchange/preset.rs); the npm package interprets the copy written here
(src/exchange-preset.ts), which also holds the `clerk()`, `auth0()`, ...
factories and their option types, with the documentation the JSON carries. A
preset added to the JSON is therefore usable in both languages after running
this script, without new code.

The JSON is checked strictly first (unknown members, option kinds, rule
conditions, template placeholders that name no option), so a mistake in it
fails here, in CI, rather than in either interpreter.

Usage:
  python3 scripts/build-exchange-presets.py           write the TypeScript file
  python3 scripts/build-exchange-presets.py --check   exit 1 if it is out of date or the JSON is invalid

Standard library only. The output depends only on the JSON.
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = "crates/tower/src/exchange/presets.json"
OUTPUT = "packages/latticegate/src/exchange-presets.ts"

KINDS = {
    # kind: (TypeScript type, optional)
    "origin": ("string", False),
    "origins": ("readonly string[]", False),
    "host": ("string", False),
    "string": ("string", False),
    "strings": ("string | readonly string[]", False),
    "url": ("string", False),
    "baseUrl": ("string", False),
    "name": ("string", False),
    "uuid": ("string", False),
    "algorithms": ("readonly ClassicalAlgorithm[]", False),
    "mediaType": ("string", True),
    "flag": ("boolean", True),
}
LISTS = {"origins", "strings", "algorithms"}
ALGORITHMS = {"RS256", "ES256", "EdDSA"}
PRESET_KEYS = {
    "name", "provider", "doc", "sources", "notObject", "options", "hints", "issuer", "issuerSource",
    "issuerHints", "pastTimes", "jwksUri", "jwksUriSource", "algorithms", "algorithmsSource", "types", "typeOptional",
    "typesSource", "untypedOption", "audience", "accepts", "emptyHint", "emptyHintSource", "hmacHint", "rules",
}
REQUIRED_PRESET_KEYS = {
    "name", "provider", "doc", "sources", "notObject", "options", "hints", "issuer", "jwksUri",
    "algorithms", "types", "typeOptional", "audience", "accepts", "emptyHint", "rules",
}
OPTION_KEYS = {"name", "kind", "example", "default", "missing", "invalid", "refuse", "doc", "source"}
RULE_KEYS = {"refuse", "unless", "message", "source"}
CONDITION_KEYS = {"claim", "any", "all", "present", "isNot", "equals", "notEqual", "endsWith", "in"}
AUDIENCE_KEYS = {"claim", "values", "missingHint", "mismatchHint"}
AUDIENCE_CLAIMS = ("aud", "azp", "client_id")
ISSUER_HINT_KEYS = {"issuer", "message", "source"}
PAST_TIME_KEYS = {"claim", "missing", "source"}
# Time claims the verifier checks for every preset; pastTimes names others.
CHECKED_TIMES = {"exp", "nbf", "iat"}
# Kinds whose values `refuse` can name: one text, or a list of texts.
REFUSABLE = {"string", "strings", "uuid", "name"}
# What the interpreters keep at run time; documentation stays in the JSON.
RUNTIME_PRESET_KEYS = [
    "name", "provider", "notObject", "options", "hints", "issuer", "issuerHints", "pastTimes", "jwksUri", "algorithms",
    "types", "typeOptional", "untypedOption", "audience", "accepts", "emptyHint", "hmacHint", "rules",
]
RUNTIME_OPTION_KEYS = ["name", "kind", "example", "default", "missing", "invalid", "refuse"]
NAME_CHARS = re.compile(r"[A-Za-z0-9._~-]+")
UUID_FORM = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
FIELD = re.compile(r"\{([^{}]*)\}")


class Invalid(Exception):
    pass


def fail(where, message):
    raise Invalid(f"{SOURCE}: {where}: {message}")


def strings(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def check_template(where, template, options, allow_claims=False):
    if not isinstance(template, str):
        fail(where, "must be a string")
    if template.count("{") != template.count("}"):
        fail(where, "has an unbalanced { or }")
    for field in FIELD.findall(template):
        if allow_claims and field.startswith("claim:"):
            if not field[len("claim:"):]:
                fail(where, "{claim:} names no claim")
            continue
        if "?" in field:
            name = field.split("?", 1)[0]
            if options.get(name) != "flag":
                fail(where, f"{{{field}}}: {name} is not a flag option")
            continue
        name, _, flt = field.partition("|")
        if name not in options:
            fail(where, f"{{{field}}} names no option of the preset")
        if flt not in ("", "json", "list"):
            fail(where, f"{{{field}}}: the filters are |json and |list")


def check_condition(where, condition, top=True):
    if not isinstance(condition, dict) or not condition:
        fail(where, "a condition is a non-empty object")
    unknown = set(condition) - CONDITION_KEYS
    if unknown:
        fail(where, f"unknown members {sorted(unknown)}")
    for combinator in ("any", "all"):
        if combinator in condition:
            items = condition[combinator]
            if set(condition) != {combinator} or not isinstance(items, list) or not items:
                fail(where, f"{combinator} is a non-empty list of conditions, alone in its object")
            for index, each in enumerate(items):
                check_condition(f"{where}.{combinator}[{index}]", each, False)
            return
    claim = condition.get("claim")
    if isinstance(claim, list):
        if not claim or not all(isinstance(step, str) and step for step in claim):
            fail(where, "a claim path is a non-empty list of non-empty names")
    elif not isinstance(claim, str) or not claim:
        fail(where, "claim is required: a name, or a path (a list of names)")
    if len(condition) == 1:
        fail(where, "a condition tests something besides naming its claim")
    if "present" in condition and not isinstance(condition["present"], bool):
        fail(where, "present is true or false")
    if "isNot" in condition and condition["isNot"] not in ("string", "nonEmptyString"):
        fail(where, 'isNot is "string" or "nonEmptyString"')
    for name in ("equals", "notEqual"):
        if name in condition and isinstance(condition[name], (list, dict)):
            fail(where, f"{name} compares with a string, number, boolean or null")
    if "endsWith" in condition and not isinstance(condition["endsWith"], str):
        fail(where, "endsWith is a string")
    if "in" in condition and (
        not isinstance(condition["in"], list) or any(isinstance(v, (list, dict)) for v in condition["in"])
    ):
        fail(where, "in is a list of strings, numbers, booleans or null")


def check(data):
    if not isinstance(data, dict) or set(data) != {"about", "version", "presets"}:
        fail("top level", "must have exactly about, version and presets")
    if data["version"] != 1:
        fail("version", "this script knows version 1")
    names = []
    for index, preset in enumerate(data["presets"]):
        where = f"presets[{index}]"
        if not isinstance(preset, dict):
            fail(where, "must be an object")
        unknown = set(preset) - PRESET_KEYS
        if unknown:
            fail(where, f"unknown members {sorted(unknown)}")
        missing = REQUIRED_PRESET_KEYS - set(preset)
        if missing:
            fail(where, f"missing members {sorted(missing)}")
        name = preset["name"]
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9]*", name):
            fail(where, "name is lower-case letters and digits (it becomes a function name)")
        if name in names:
            fail(where, f"the name {name} is used twice")
        names.append(name)
        where = f"preset {name}"
        for key in ("provider", "notObject", "accepts", "emptyHint"):
            if not isinstance(preset[key], str) or not preset[key]:
                fail(where, f"{key} is a non-empty string")
        if not strings(preset["doc"]) or not preset["doc"] or not strings(preset["sources"]):
            fail(where, "doc is a non-empty list of lines, sources a list of lines")
        options = {}
        for option in preset["options"]:
            if not isinstance(option, dict) or set(option) - OPTION_KEYS:
                fail(where, f"option {option!r}: unknown members")
            oname = option.get("name")
            if not isinstance(oname, str) or not re.fullmatch(r"[a-z][A-Za-z0-9]*", oname) or oname in options:
                fail(where, f"option name {oname!r}: camelCase, once")
            if option.get("kind") not in KINDS:
                fail(where, f"option {oname}: kind is one of {sorted(KINDS)}")
            if not strings(option.get("doc")) or not option["doc"]:
                fail(where, f"option {oname}: doc is a non-empty list of lines")
            kind = option["kind"]
            if kind == "origin" and not isinstance(option.get("example"), str):
                fail(where, f"option {oname}: an origin option has an example")
            needs_invalid = ("host", "string", "strings", "baseUrl", "name", "uuid", "algorithms", "mediaType")
            if kind in needs_invalid and not option.get("invalid"):
                fail(where, f"option {oname}: a {kind} option has an invalid message")
            if kind == "origins" and not (option.get("missing") and option.get("invalid")):
                fail(where, f"option {oname}: an origins option has missing and invalid messages")
            if kind == "mediaType" and not isinstance(option.get("default"), str):
                fail(where, f"option {oname}: a mediaType option has a default")
            if "default" in option and kind not in ("mediaType", "name"):
                fail(where, f"option {oname}: only mediaType and name options have a default")
            if kind == "name" and "default" in option and not (
                isinstance(option["default"], str)
                and NAME_CHARS.fullmatch(option["default"])
                and option["default"] not in (".", "..")
            ):
                fail(where, f"option {oname}: the default of a name option is a name")
            if "refuse" in option:
                refuse = option["refuse"]
                if kind not in REFUSABLE:
                    fail(where, f"option {oname}: refuse applies to {sorted(REFUSABLE)} options")
                if not isinstance(refuse, dict) or not refuse or not all(
                    isinstance(v, str) and v for v in refuse.values()
                ):
                    fail(where, f"option {oname}: refuse maps refused values to messages")
                if kind == "uuid" and not all(UUID_FORM.fullmatch(value) for value in refuse):
                    fail(where, f"option {oname}: a refused UUID is written in lower case")
            options[oname] = kind
        if not isinstance(preset["hints"], dict) or not all(isinstance(v, str) for v in preset["hints"].values()):
            fail(where, "hints map option names to advice")
        for hinted in preset["hints"]:
            if hinted in options:
                fail(where, f"hint {hinted} names an option the preset has")
        for key in ("issuer", "jwksUri", "accepts"):
            check_template(f"{where}.{key}", preset[key], options)
        algorithms = preset["algorithms"]
        if isinstance(algorithms, str):
            if FIELD.fullmatch(algorithms) is None or options.get(algorithms[1:-1]) != "algorithms":
                fail(where, "algorithms is a list, or {name} of an algorithms option")
        elif not strings(algorithms) or not algorithms or set(algorithms) - ALGORITHMS:
            fail(where, f"algorithms are some of {sorted(ALGORITHMS)}")
        if not strings(preset["types"]) or not preset["types"]:
            fail(where, "types is a non-empty list")
        for type_ in preset["types"]:
            check_template(f"{where}.types", type_, options)
        if not isinstance(preset["typeOptional"], bool):
            fail(where, "typeOptional is true or false")
        if "untypedOption" in preset and options.get(preset["untypedOption"]) != "flag":
            fail(where, "untypedOption names a flag option")
        for hindex, hint in enumerate(preset.get("issuerHints", [])):
            hwhere = f"{where}.issuerHints[{hindex}]"
            if not isinstance(hint, dict) or set(hint) - ISSUER_HINT_KEYS or not {"issuer", "message"} <= set(hint):
                fail(hwhere, "an issuer hint is { issuer, message, source? }")
            check_template(f"{hwhere}.issuer", hint["issuer"], options)
            if not isinstance(hint["message"], str) or not hint["message"] or "{" in hint["message"]:
                fail(hwhere, "message is a non-empty string without placeholders")
        if "issuerHints" in preset and (not isinstance(preset["issuerHints"], list) or not preset["issuerHints"]):
            fail(where, "issuerHints is a non-empty list when present")
        if "pastTimes" in preset:
            past_times = preset["pastTimes"]
            if not isinstance(past_times, list) or not past_times:
                fail(where, "pastTimes is a non-empty list when present")
            seen_times = set()
            for pindex, past in enumerate(past_times):
                pwhere = f"{where}.pastTimes[{pindex}]"
                if not isinstance(past, dict) or set(past) - PAST_TIME_KEYS or not {"claim", "missing"} <= set(past):
                    fail(pwhere, "a past time is { claim, missing, source? }")
                claim = past["claim"]
                if not isinstance(claim, str) or not claim or claim in CHECKED_TIMES or claim in seen_times:
                    fail(pwhere, "claim is a time claim other than exp, nbf and iat (which every preset checks), once")
                seen_times.add(claim)
                if not isinstance(past["missing"], str) or not past["missing"] or "{" in past["missing"]:
                    fail(pwhere, "missing is a non-empty message without placeholders")
        audience = preset["audience"]
        if (
            not isinstance(audience, dict)
            or not {"claim", "values"} <= set(audience)
            or set(audience) - AUDIENCE_KEYS
            or audience["claim"] not in AUDIENCE_CLAIMS
        ):
            fail(where, 'audience is { "claim": "aud", "azp" or "client_id", "values": ..., "missingHint"?, "mismatchHint"? }')
        for key in ("missingHint", "mismatchHint"):
            if key in audience and (not isinstance(audience[key], str) or not audience[key] or "{" in audience[key]):
                fail(where, f"audience.{key} is a non-empty string without placeholders")
        values = audience["values"]
        if isinstance(values, str):
            if FIELD.fullmatch(values) is None or options.get(values[1:-1]) not in LISTS:
                fail(where, "audience.values is a list, or {name} of a list option")
        elif not strings(values) or not values:
            fail(where, "audience.values is a non-empty list")
        else:
            for value in values:
                check_template(f"{where}.audience.values", value, options)
        if "hmacHint" in preset and not isinstance(preset["hmacHint"], str):
            fail(where, "hmacHint is a string")
        for rindex, rule in enumerate(preset["rules"]):
            rwhere = f"{where}.rules[{rindex}]"
            if not isinstance(rule, dict) or set(rule) - RULE_KEYS or "refuse" not in rule or "message" not in rule:
                fail(rwhere, "a rule is { refuse, message, unless?, source? }")
            check_condition(rwhere, rule["refuse"])
            check_template(f"{rwhere}.message", rule["message"], {}, allow_claims=True)
            if "unless" in rule and options.get(rule["unless"]) != "flag":
                fail(rwhere, "unless names a flag option")
    return names


def comment(lines, indent=""):
    out = [f"{indent}/**"]
    for line in lines:
        out.append(f"{indent} *{' ' if line else ''}{line}".rstrip())
    out.append(f"{indent} */")
    return out


def type_name(name):
    return name[0].upper() + name[1:]


def runtime(preset):
    kept = {}
    for key in RUNTIME_PRESET_KEYS:
        if key not in preset:
            continue
        if key == "options":
            kept[key] = [{k: o[k] for k in RUNTIME_OPTION_KEYS if k in o} for o in preset[key]]
        elif key == "rules":
            kept[key] = [{k: r[k] for k in ("refuse", "unless", "message") if k in r} for r in preset[key]]
        elif key == "issuerHints":
            kept[key] = [{k: h[k] for k in ("issuer", "message")} for h in preset[key]]
        elif key == "pastTimes":
            kept[key] = [{k: t[k] for k in ("claim", "missing")} for t in preset[key]]
        else:
            kept[key] = preset[key]
    return kept


def render(data, names):
    out = [
        f"// Generated by scripts/build-exchange-presets.py from {SOURCE}:",
        "// do not edit. Change the JSON, then run the script (CI runs it with --check).",
        "",
        'import type { ClassicalAlgorithm } from "./classical.js";',
        'import { type PresetData, preset, type Upstream } from "./exchange-preset.js";',
        "",
        "/** The name of each preset of `latticegate/exchange`. */",
        "export type PresetName = " + " | ".join(json.dumps(name) for name in names) + ";",
        "",
    ]
    for preset in data["presets"]:
        constant = preset["name"].upper()
        body = json.dumps(runtime(preset), indent=2, ensure_ascii=False)
        out.append(f"const {constant}: PresetData = {body};")
        out.append("")
    out += comment(["Every preset, in the order of presets.json. Not exported by the package."])
    out.append(
        "export const PRESETS: readonly PresetData[] = ["
        + ", ".join(p["name"].upper() for p in data["presets"])
        + "];"
    )
    for preset in data["presets"]:
        name = preset["name"]
        options = type_name(name) + "Options"
        out.append("")
        out += comment([f"Options for {{@link {name}}}."])
        out.append(f"export interface {options} {{")
        for option in preset["options"]:
            ts_type, optional = KINDS[option["kind"]]
            optional = optional or "default" in option
            out += comment(option["doc"], "  ")
            out.append(f"  readonly {option['name']}{'?' if optional else ''}: {ts_type};")
        out.append("}")
        out.append("")
        lines = list(preset["doc"])
        if preset["sources"]:
            lines += [""] + preset["sources"]
        out += comment(lines)
        out.append(f"export function {name}(options: {options}): Upstream {{")
        out.append(f"  return preset({name.upper()}, options);")
        out.append("}")
    return "\n".join(out) + "\n"


def main():
    args = sys.argv[1:]
    if args not in ([], ["--check"]):
        print(__doc__, file=sys.stderr)
        return 2
    with open(os.path.join(ROOT, SOURCE), encoding="utf-8") as handle:
        try:
            data = json.load(handle, object_pairs_hook=no_duplicates)
        except (ValueError, Invalid) as error:
            print(f"{SOURCE}: {error}", file=sys.stderr)
            return 1
    try:
        names = check(data)
    except Invalid as error:
        print(error, file=sys.stderr)
        return 1
    text = render(data, names)
    path = os.path.join(ROOT, OUTPUT)
    if args == ["--check"]:
        try:
            with open(path, encoding="utf-8") as handle:
                current = handle.read()
        except FileNotFoundError:
            current = None
        if current != text:
            print(f"{OUTPUT} is out of date: run python3 scripts/build-exchange-presets.py", file=sys.stderr)
            return 1
        print(f"{OUTPUT} is up to date ({len(names)} presets)")
        return 0
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    print(f"wrote {OUTPUT} ({len(names)} presets)")
    return 0


def no_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise Invalid(f"the member {key!r} appears twice in one object")
        seen[key] = value
    return seen


if __name__ == "__main__":
    sys.exit(main())
