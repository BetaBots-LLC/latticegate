#!/usr/bin/env bash
# Publishes the workspace's crates to crates.io in dependency order.
#
# Safe to re-run: a crate whose version is already on crates.io is skipped,
# so a release interrupted half-way can be resumed. Used by
# .github/workflows/release.yml (with a short-lived token from crates.io
# trusted publishing) and by hand for the first release of a new crate,
# which crates.io requires to be published with a personal token
# (docs/releasing.md).
#
# Usage: scripts/publish-crates.sh --pending     list the crates whose current version is not on crates.io yet
#        scripts/publish-crates.sh --dry-run     package and build everything, upload nothing
#        scripts/publish-crates.sh --dry-run --allow-dirty   the same, with uncommitted changes
#        scripts/publish-crates.sh --execute     publish (irreversible: a version can be yanked, never replaced)
#
# Publishing needs a clean working tree: what is uploaded is what is committed.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Dependency order, dev-dependencies included. check_order below fails if the
# list and the workspace disagree, so a new crate cannot be forgotten. Members
# with `publish = false` (examples/axum) are not in the list, and cargo
# neither packages nor publishes them.
CRATES=(
  latticegate-ct-grind
  latticegate-dit
  latticegate-keccak
  latticegate-policy
  latticegate-rng
  latticegate-ct
  latticegate-mldsa
  latticegate-slhdsa
  latticegate-mlkem
  latticegate
  latticegate-jose
  latticegate-tower
  latticegate-actix
  latticegate-cli
)

mode="${1:-}"
case "$mode" in
  --pending | --dry-run | --execute) ;;
  *)
    echo "usage: scripts/publish-crates.sh --pending | --dry-run | --execute" >&2
    exit 2
    ;;
esac

check_order() {
  cargo metadata --format-version 1 --no-deps --quiet | python3 -c '
import json, sys
order = sys.argv[1:]
# publish = false is an empty list of registries.
packages = [p for p in json.load(sys.stdin)["packages"] if p.get("publish") != []]
names = {p["name"] for p in packages}
problems = []
if set(order) != names:
    problems.append(f"list and workspace differ: {sorted(set(order) ^ names)}")
for p in packages:
    if p["name"] not in order:
        continue
    for d in p["dependencies"]:
        if d["name"] in names and d["name"] != p["name"] and order.index(d["name"]) > order.index(p["name"]):
            problems.append(p["name"] + " is listed before its dependency " + d["name"])
for problem in problems:
    print("publish-crates: " + problem, file=sys.stderr)
sys.exit(1 if problems else 0)
' "${CRATES[@]}"
}

check_order
version="$(cargo metadata --format-version 1 --no-deps --quiet \
  | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "latticegate"))')"

# Whether this version of a crate is on crates.io. Anything other than a clear
# yes or no (a network error, a rate limit) stops the script: guessing "no"
# would attempt to publish, and guessing "yes" would skip a crate.
published() {
  local status
  status="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 30 \
    --user-agent "latticegate-release (https://github.com/BetaBots-LLC/latticegate)" \
    "https://crates.io/api/v1/crates/$1/$version")"
  case "$status" in
    200) return 0 ;;
    404) return 1 ;;
    *)
      echo "publish-crates: crates.io answered $status for $1 $version; try again" >&2
      exit 1
      ;;
  esac
}

if [ "$mode" = "--pending" ]; then
  for crate in "${CRATES[@]}"; do
    published "$crate" || echo "$crate"
  done
  exit 0
fi

if [ "$mode" = "--dry-run" ]; then
  # All crates at once: cargo resolves the not-yet-published ones against
  # each other, which a crate-by-crate dry run cannot do.
  dirty=()
  [ "${2:-}" = "--allow-dirty" ] && dirty=(--allow-dirty)
  # The expansion is written this way for bash 3.2 (macOS), where an empty
  # array counts as unset under `set -u`.
  # A dry run must not reuse anything from an earlier one. cargo treats the
  # packaged crates as registry crates, which never change for one version:
  # it keeps the unpacked sources in $CARGO_HOME/registry/src/-<hash>/ and
  # the compiled crates in the target directory, so a later dry run would
  # check each crate against its dependencies as they were at the first one
  # (and pass or fail wrongly). Build in a directory of its own and remove
  # this workspace's crates from both places first; other dependencies stay
  # compiled.
  target="$(cargo metadata --format-version 1 --no-deps --quiet \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
  export CARGO_TARGET_DIR="$target/publish-dry-run"
  if [ -d "$CARGO_TARGET_DIR" ]; then
    find "$CARGO_TARGET_DIR" -depth -name '*latticegate*' -exec rm -rf {} +
  fi
  cargo_home="${CARGO_HOME:-$HOME/.cargo}"
  for crate in "${CRATES[@]}"; do
    rm -rf "$cargo_home"/registry/src/-*/"$crate-$version"
  done
  cargo publish --workspace --locked --dry-run ${dirty[@]+"${dirty[@]}"}
  echo "publish-crates: dry run of ${#CRATES[@]} crates at version $version succeeded; nothing was uploaded"
  exit 0
fi

for crate in "${CRATES[@]}"; do
  if published "$crate"; then
    echo "skip    $crate $version (already on crates.io)"
    continue
  fi
  echo "publish $crate $version"
  # cargo waits until the new version is in the index before it returns, so
  # the next crate can depend on it.
  cargo publish --locked -p "$crate"
done
echo "publish-crates: ${#CRATES[@]} crates at version $version are on crates.io"
