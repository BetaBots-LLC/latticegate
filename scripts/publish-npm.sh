#!/usr/bin/env bash
# Builds, packs and publishes the npm packages: latticegate, then
# latticegate-mcp (which depends on it).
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
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

mode="${1:-}"
case "$mode" in
  --dry-run | --execute) ;;
  *)
    echo "usage: scripts/publish-npm.sh --dry-run | --execute" >&2
    exit 2
    ;;
esac

PACKAGES=(latticegate latticegate-mcp)
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

pnpm install --frozen-lockfile
pnpm --filter latticegate build
pnpm --filter latticegate-mcp build

for package in "${PACKAGES[@]}"; do
  directory="packages/${package/latticegate-mcp/mcp}"
  version="$(node -p "require('./$directory/package.json').version")"
  if npm view "$package@$version" version >/dev/null 2>&1; then
    echo "skip    $package $version (already on npm)"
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
    echo "dry run $package $version"
    npm publish "$tarball" --access public --dry-run
  else
    echo "publish $package $version"
    npm publish "$tarball" --access public
  fi
done
[ "$mode" = "--dry-run" ] && echo "publish-npm: dry run succeeded; nothing was uploaded" || echo "publish-npm: done"
