#!/usr/bin/env bash
# Publishes the npm packages of the command-line tool that
# scripts/assemble-npm-cli.py wrote into a directory: the five platform
# packages first, then latticegate-cli, so that the launcher is never on npm
# before the binaries it lists.
#
# Safe to re-run: a version that is already on npm is skipped. Used by
# .github/workflows/release.yml (trusted publishing; provenance is attached
# automatically) and by hand for the first release of these packages, which
# npm requires to be published by a person (docs/releasing.md).
#
# Usage: scripts/publish-npm-cli.sh DIR --dry-run     check the tarballs and show what would be uploaded
#        scripts/publish-npm-cli.sh DIR --execute     publish (irreversible: a version can never be reused)
#        scripts/publish-npm-cli.sh DIR --execute --skip-new
#            what the release workflow runs: a package that has never been on
#            npm is left for its first release by hand, and so is the launcher
#            while any binary it lists is missing
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

dir="${1:-}"
mode="${2:-}"
skip_new="${3:-}"
case "$mode" in
  --dry-run | --execute) ;;
  *) dir="" ;;
esac
if [ -z "$dir" ] || { [ -n "$skip_new" ] && [ "$skip_new" != "--skip-new" ]; }; then
  echo "usage: scripts/publish-npm-cli.sh DIR --dry-run | --execute [--skip-new]" >&2
  exit 2
fi
if [ ! -d "$dir" ]; then
  echo "publish-npm-cli: $dir is not a directory (a relative path is read from the repository's root); give the directory that scripts/assemble-npm-cli.py wrote" >&2
  exit 1
fi
# Absolute: npm reads `npm-cli/x.tgz`, a relative path that does not begin
# with `./`, as the GitHub repository npm-cli/x.tgz and tries to clone it.
dir="$(cd "$dir" && pwd)"

PLATFORMS=(linux-x64 linux-arm64 darwin-arm64 darwin-x64 win32-x64)
version="$(node -p "require('./packages/cli/package.json').version")"

# 200 or 404 from the registry; anything else (a network error, a rate limit)
# stops the script: guessing would either skip a package or publish twice.
registry() {
  local status
  status="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 30 "https://registry.npmjs.org/$1")"
  case "$status" in
    200) return 0 ;;
    404) return 1 ;;
    *)
      echo "publish-npm-cli: the npm registry answered $status for $1; try again" >&2
      exit 1
      ;;
  esac
}

held=0
for package in "${PLATFORMS[@]/#/latticegate-cli-}" latticegate-cli; do
  tarball="$dir/$package-$version.tgz"
  if [ ! -f "$tarball" ]; then
    echo "publish-npm-cli: $tarball is missing; run scripts/assemble-npm-cli.py first" >&2
    exit 1
  fi
  # The tarball must be the package it is named after, at this version.
  found="$(tar -xOzf "$tarball" package/package.json | node -e 'const m = JSON.parse(require("fs").readFileSync(0, "utf8")); console.log(m.name + "@" + m.version);')"
  if [ "$found" != "$package@$version" ]; then
    echo "publish-npm-cli: $tarball holds $found, not $package@$version; assemble again into an empty directory" >&2
    exit 1
  fi
  if registry "$package/$version"; then
    echo "skip    $package $version (already on npm)"
    continue
  fi
  if [ "$mode" = "--dry-run" ]; then
    echo "dry run $package $version"
    npm publish "$tarball" --access public --dry-run
    continue
  fi
  if [ -n "$skip_new" ] && ! registry "$package"; then
    echo "new     $package: not on npm yet; its first version is published by hand (docs/releasing.md)"
    held=1
    continue
  fi
  if [ "$package" = latticegate-cli ] && [ "$held" = 1 ]; then
    echo "hold    latticegate-cli $version: a platform package it lists is not on npm yet"
    continue
  fi
  echo "publish $package $version"
  npm publish "$tarball" --access public
done
if [ "$mode" = "--dry-run" ]; then
  echo "publish-npm-cli: dry run succeeded; nothing was uploaded"
elif [ "$held" = 1 ]; then
  echo "publish-npm-cli: done, except for the packages above that need their first release by hand"
else
  echo "publish-npm-cli: done"
fi
