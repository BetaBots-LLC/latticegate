#!/usr/bin/env bash
# Builds, packs and publishes the npm packages: latticegate, then
# latticegate-mcp and latticegate-aws-kms (which depend on it; the signer for
# AWS KMS, ADR 0019), then create-latticegate (the starter that
# `npm create latticegate` runs; ADR 0009).
#
# Safe to re-run: a version that is already on npm is skipped. The packages
# are packed with pnpm, which replaces the `workspace:*` dependency with the
# real version, and the tarballs are published with npm, which is what npm's
# trusted publishing and provenance need. Used by
# .github/workflows/release.yml and by hand for the first release
# (docs/releasing.md).
#
# Usage: scripts/publish-npm.sh --dry-run     build, pack and show what would be uploaded
#        scripts/publish-npm.sh --execute     publish (irreversible: a version can never be reused)
#        scripts/publish-npm.sh --execute --skip-new
#            what the release workflow runs: a package that has never been on
#            npm has no trusted publisher yet, so it is left for its first
#            release by hand (docs/releasing.md)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

mode="${1:-}"
skip_new="${2:-}"
case "$mode" in
  --dry-run | --execute) ;;
  *) mode="" ;;
esac
if [ -z "$mode" ] || { [ -n "$skip_new" ] && [ "$skip_new" != "--skip-new" ]; }; then
  echo "usage: scripts/publish-npm.sh --dry-run | --execute [--skip-new]" >&2
  exit 2
fi

# 200 or 404 from the registry; anything else (a network error, a rate limit)
# stops the script: guessing would either skip a package or publish twice.
registry() {
  local status
  status="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 30 "https://registry.npmjs.org/$1")"
  case "$status" in
    200) return 0 ;;
    404) return 1 ;;
    *)
      echo "publish-npm: the npm registry answered $status for $1; try again" >&2
      exit 1
      ;;
  esac
}

PACKAGES=(latticegate latticegate-mcp latticegate-aws-kms create-latticegate)
# The first version of latticegate with createIssuer's signer: the AWS KMS
# signer, whose peer dependency is latticegate ^<its version>, is never
# published at a lower one.
FIRST_WITH_SIGNER=0.2.0
at_least() {
  node -e 'const v = (t) => t.split("-")[0].split(".").map(Number); const [a, b] = [v(process.argv[1]), v(process.argv[2])];
    process.exit((a[0] - b[0] || a[1] - b[1] || a[2] - b[2]) >= 0 ? 0 : 1)' "$1" "$2"
}
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

pnpm install --frozen-lockfile
pnpm --filter latticegate build
pnpm --filter latticegate-mcp build
pnpm --filter latticegate-aws-kms build
# The starter's templates must be what the tested examples make (ADR 0009),
# and it carries the licences, as the build copies them into packages/latticegate.
node packages/create-latticegate/scripts/build-templates.mjs --check
cp LICENSE-MIT LICENSE-APACHE packages/create-latticegate/

for package in "${PACKAGES[@]}"; do
  case "$package" in
    latticegate-mcp) directory=packages/mcp ;;
    latticegate-aws-kms) directory=packages/aws-kms ;;
    *) directory="packages/$package" ;;
  esac
  version="$(node -p "require('./$directory/package.json').version")"
  too_early=""
  if [ "$package" = latticegate-aws-kms ] && ! at_least "$version" "$FIRST_WITH_SIGNER"; then
    if [ "$mode" = "--execute" ]; then
      echo "refuse  $package $version: latticegate $version has no signer option; it is first published with $FIRST_WITH_SIGNER"
      continue
    fi
    too_early=" (--execute would refuse it: it is first published with $FIRST_WITH_SIGNER)"
  fi
  if npm view "$package@$version" version >/dev/null 2>&1; then
    echo "skip    $package $version (already on npm)"
    continue
  fi
  if [ "$mode" = "--execute" ] && [ -n "$skip_new" ] && ! registry "$package"; then
    echo "new     $package: not on npm yet; its first version is published by hand (docs/releasing.md)"
    continue
  fi
  pnpm --filter "$package" pack --pack-destination "$out" >/dev/null
  tarball="$(ls "$out"/"$package"-"$version".tgz)"
  # The packed manifest must not carry the workspace protocol.
  if tar -xOzf "$tarball" package/package.json | grep -q '"workspace:'; then
    echo "publish-npm: $tarball still contains a workspace: dependency" >&2
    exit 1
  fi
  if [ "$mode" = "--dry-run" ]; then
    echo "dry run $package $version$too_early"
    npm publish "$tarball" --access public --dry-run
  else
    echo "publish $package $version"
    npm publish "$tarball" --access public
  fi
done
[ "$mode" = "--dry-run" ] && echo "publish-npm: dry run succeeded; nothing was uploaded" || echo "publish-npm: done"
