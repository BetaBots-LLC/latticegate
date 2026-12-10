#!/usr/bin/env python3
"""Checks that a Cargo.lock holds no crates.io package younger than a waiting
period (14 days by default), the rule pnpm's minimum release age applies to
the npm side; signers/aws-kms/Cargo.lock follows it (docs/releasing.md).

    python3 scripts/check-lock-age.py signers/aws-kms/Cargo.lock [--days 14]

For each younger package it prints the newest version at least that old that
cargo could take instead (`cargo update -p NAME --precise VERSION`), or why
none: every older version yanked, or the version is a floor named in ALLOWED.
One request to the crates.io API per package, one a second (its crawler
policy): about four minutes for this lockfile. Exit status 1 if a package is
too young and not allowed.
"""
import datetime
import json
import re
import sys
import time
import urllib.request

# Younger than the waiting period on purpose, with the reason. Remove an entry
# once the version is old enough.
ALLOWED = {
    ("serde_json", "1.0.157"): "the workspace's floor: it fixes RUSTSEC-2026-0649 and RUSTSEC-2026-0650",
    ("serde", "1.0.230"): "serde_json 1.0.157 needs 1.0.229 or later, and 1.0.229 is yanked",
    ("serde_core", "1.0.230"): "as serde",
    ("serde_derive", "1.0.230"): "as serde",
    ("pin-project-lite", "0.2.19"): "every 0.2.x from 0.2.7 to 0.2.18 is yanked",
}
AGENT = "latticegate-lock-age (https://github.com/BetaBots-LLC/latticegate)"


def versions(name):
    found, url = [], f"https://crates.io/api/v1/crates/{name}/versions?per_page=100"
    while url and len(found) < 300:
        request = urllib.request.Request(url, headers={"User-Agent": AGENT})
        for attempt in range(4):
            try:
                with urllib.request.urlopen(request, timeout=60) as answer:
                    page = json.load(answer)
                break
            except (OSError, ValueError) as error:  # URLError and timeouts are OSError
                if attempt == 3:
                    sys.exit(f"crates.io did not answer for {name} ({error}); run the check again later")
                time.sleep(5 * (attempt + 1))
        time.sleep(1.1)
        found += page["versions"]
        following = page["meta"].get("next_page")
        url = f"https://crates.io/api/v1/crates/{name}/versions{following}" if following else None
    return found


def numbers(version):
    return tuple(int(part) for part in re.findall(r"\d+", version.split("-")[0].split("+")[0])[:3])


def main():
    args = sys.argv[1:]
    days = 14
    if "--days" in args:
        days = int(args[args.index("--days") + 1])
        del args[args.index("--days") : args.index("--days") + 2]
    if len(args) != 1:
        sys.exit(__doc__)
    now = datetime.datetime.now(datetime.timezone.utc)
    age = lambda record: (now - datetime.datetime.fromisoformat(record["created_at"].replace("Z", "+00:00"))).days
    text = open(args[0], encoding="utf-8").read()
    packages = re.findall(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"\nsource = "registry', text)
    problems = 0
    for name, version in packages:
        records = versions(name)
        mine = next((record for record in records if record["num"] == version), None)
        if mine is None:
            print(f"unknown {name} {version}")
            problems += 1
            continue
        if age(mine) >= days:
            continue
        if (name, version) in ALLOWED:
            print(f"allowed {name} {version} ({age(mine)} days): {ALLOWED[(name, version)]}")
            continue
        mine_numbers = numbers(version)
        compatible = lambda v: v[0] == mine_numbers[0] and (mine_numbers[0] > 0 or v[1] == mine_numbers[1])
        older = sorted(
            (r for r in records if not r["yanked"] and "-" not in r["num"] and compatible(numbers(r["num"]))
             and numbers(r["num"]) < mine_numbers and age(r) >= days),
            key=lambda r: numbers(r["num"]),
        )
        instead = f"cargo update -p {name}@{version} --precise {older[-1]['num']}" if older else "no older version"
        print(f"young   {name} {version} ({age(mine)} days): {instead}")
        problems += 1
    print(f"{len(packages)} crates.io packages, {problems} younger than {days} days and not allowed")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
