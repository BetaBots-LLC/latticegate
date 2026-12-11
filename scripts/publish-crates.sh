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
# Also publishes the crates outside the workspace (OUTSIDE below), last, and
# never at a version below FIRST_WITH_SIGNER, whose core crates lack the
# interface they implement.
#
# Usage: scripts/publish-crates.sh --pending     list the crates whose current version is not on crates.io yet
#        scripts/publish-crates.sh --dry-run     package and build everything, upload nothing
#        scripts/publish-crates.sh --dry-run --allow-dirty   the same, with uncommitted changes
#        scripts/publish-crates.sh --check-outside DIR [--allow-dirty]
#            what --dry-run does after packaging the workspace, alone: build each
#            crate outside the workspace, as packaged, against the workspace's
#            packaged crates in DIR (the .crate files of `cargo package --workspace`)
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

# Crates outside the workspace, each with its own lockfile, published after
# the workspace's crates by --manifest-path: latticegate-aws-kms keeps the
# AWS SDK out of the workspace (decision record 0019). It depends on
# latticegate-jose and latticegate, so it comes last.
OUTSIDE=(signers/aws-kms)
# The first version of latticegate-jose with the Signer trait: the crates in
# OUTSIDE are never published at a lower version.
FIRST_WITH_SIGNER=0.2.0

mode="${1:-}"
case "$mode" in
  --pending | --dry-run | --execute | --check-outside) ;;
  *)
    echo "usage: scripts/publish-crates.sh --pending | --dry-run | --check-outside DIR | --execute" >&2
    exit 2
    ;;
esac

# Whether version $1 is $2 or later (major.minor.patch).
at_least() {
  python3 -c 'import sys; v = lambda t: [int(x) for x in t.split("-")[0].split(".")]; sys.exit(0 if v(sys.argv[1]) >= v(sys.argv[2]) else 1)' "$1" "$2"
}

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

# The name of the crate whose manifest is directory $1's Cargo.toml (its
# workspace may have other, unpublished members).
crate_name() {
  cargo metadata --format-version 1 --no-deps --quiet --manifest-path "$1/Cargo.toml" \
    | python3 -c 'import json, os, sys
manifest = os.path.realpath(sys.argv[1])
print(next(p["name"] for p in json.load(sys.stdin)["packages"] if os.path.realpath(p["manifest_path"]) == manifest))' "$1/Cargo.toml"
}

# Builds each crate of OUTSIDE as `cargo package` makes it, against the
# workspace's packaged crates in $1 (a directory of .crate files), patched in
# for crates.io: what crates.io's build will see once they are published. So
# a crate outside the workspace that does not build against the release fails
# here, before anything is uploaded, not half-way through a release. The
# crate's own lockfile is the starting point, so its other dependencies are
# the versions it is tested with.
check_outside() {
  local packages="$1" work directory crate unpacked found=0
  work="$(mktemp -d)"
  mkdir -p "$work/registry"
  for file in "$packages"/*.crate; do
    [ -f "$file" ] || continue
    tar -xzf "$file" -C "$work/registry"
    found=$((found + 1))
  done
  if [ "$found" -lt "${#CRATES[@]}" ]; then
    echo "publish-crates: $packages holds $found of the ${#CRATES[@]} packaged workspace crates (*.crate); make them with \`cargo package --workspace --locked --no-verify\` and give its package directory" >&2
    rm -rf "$work"
    exit 1
  fi
  for directory in "${OUTSIDE[@]}"; do
    crate="$(crate_name "$directory")"
    # --exclude-lockfile: writing the package's own lockfile resolves its
    # latticegate-* dependencies on crates.io, where this version is not yet
    # before the release (cargo stops with "failed to select a version"). The
    # build below starts from the crate's lockfile, copied in.
    cargo package --manifest-path "$directory/Cargo.toml" --locked --no-verify --exclude-lockfile \
      --target-dir "$work/target" ${dirty[@]+"${dirty[@]}"} >/dev/null
    tar -xzf "$work/target/package/$crate-$version.crate" -C "$work"
    unpacked="$work/$crate-$version"
    {
      echo
      echo "[patch.crates-io]"
      for source in "$work/registry"/*-"$version"/; do
        name="$(basename "$source")"
        echo "\"${name%-"$version"}\" = { path = \"$source\" }"
      done
    } >>"$unpacked/Cargo.toml"
    cp "$directory/Cargo.lock" "$unpacked/Cargo.lock"
    echo "check   $crate $version, as packaged, against the packaged workspace crates"
    (cd "$unpacked" && CARGO_TARGET_DIR="$work/target" cargo build --quiet)
    if ! at_least "$version" "$FIRST_WITH_SIGNER"; then
      echo "note    $crate $version builds, and --execute would refuse it: it is first published with $FIRST_WITH_SIGNER"
    fi
  done
  rm -rf "$work"
}

if [ "$mode" = "--check-outside" ]; then
  dirty=()
  [ "${3:-}" = "--allow-dirty" ] && dirty=(--allow-dirty)
  [ -d "${2:-}" ] || { echo "usage: scripts/publish-crates.sh --check-outside DIR [--allow-dirty]" >&2; exit 2; }
  check_outside "$2"
  echo "publish-crates: ${#OUTSIDE[@]} crate(s) outside the workspace build against the packaged workspace crates; nothing was uploaded"
  exit 0
fi

if [ "$mode" = "--pending" ]; then
  for crate in "${CRATES[@]}"; do
    published "$crate" || echo "$crate"
  done
  if at_least "$version" "$FIRST_WITH_SIGNER"; then
    for directory in "${OUTSIDE[@]}"; do
      crate="$(crate_name "$directory")"
      published "$crate" || echo "$crate"
    done
  fi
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
  # The dry run above keeps its packages where cargo chooses (today
  # package/tmp-registry/, not package/); `cargo package` writes the same
  # crates to package/*.crate, where it documents them. Nothing is built
  # again: the dry run has verified each one.
  cargo package --workspace --locked --no-verify ${dirty[@]+"${dirty[@]}"} >/dev/null 2>&1
  check_outside "$CARGO_TARGET_DIR/package"
  echo "publish-crates: dry run of ${#CRATES[@]} crates and ${#OUTSIDE[@]} outside the workspace at version $version succeeded; nothing was uploaded"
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
for directory in "${OUTSIDE[@]}"; do
  crate="$(crate_name "$directory")"
  if ! at_least "$version" "$FIRST_WITH_SIGNER"; then
    echo "refuse  $crate $version: the core crates of $version lack the Signer trait; it is first published with $FIRST_WITH_SIGNER"
    continue
  fi
  if published "$crate"; then
    echo "skip    $crate $version (already on crates.io)"
    continue
  fi
  echo "publish $crate $version"
  # The crate's lockfile names latticegate-* as path packages; packaging
  # turns them into the crates.io versions just published above (cargo
  # waited for each to be in the index), and the build crates.io makes is
  # the one check_outside rehearsed.
  cargo publish --locked --manifest-path "$directory/Cargo.toml"
done
echo "publish-crates: ${#CRATES[@]} crates and ${#OUTSIDE[@]} outside the workspace at version $version are on crates.io"
