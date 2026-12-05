#!/usr/bin/env bash
# Checks that every commit in a range carries the author's sign-off: a
# `Signed-off-by: Name <email>` line with the author's (or committer's)
# e-mail address, which is how a contributor certifies the Developer
# Certificate of Origin (https://developercertificate.org/). `git commit -s`
# adds it. Merge commits are skipped, and so are commits authored by a bot
# account (a name ending in "[bot]", such as Dependabot), which cannot
# certify anything.
#
# Usage: scripts/check-dco.sh <base>..<head>
set -euo pipefail

range="${1:?usage: scripts/check-dco.sh <base>..<head>}"
missing=0
count=0
while read -r commit; do
  [ -n "$commit" ] || continue
  case "$(git show --no-patch --format='%an' "$commit")" in
    *"[bot]") continue ;;
  esac
  count=$((count + 1))
  author="$(git show --no-patch --format='%ae' "$commit" | tr '[:upper:]' '[:lower:]')"
  committer="$(git show --no-patch --format='%ce' "$commit" | tr '[:upper:]' '[:lower:]')"
  signers="$(git show --no-patch --format='%(trailers:key=Signed-off-by,valueonly)' "$commit" \
    | sed -n 's/.*<\([^>]*\)>.*/\1/p' | tr '[:upper:]' '[:lower:]')"
  if printf '%s\n' "$signers" | grep -Fxq -e "$author" -e "$committer"; then
    continue
  fi
  missing=$((missing + 1))
  echo "missing sign-off: $(git show --no-patch --format='%h %s (%an <%ae>)' "$commit")"
done < <(git rev-list --no-merges "$range")

if [ "$missing" -ne 0 ]; then
  cat <<'HELP'

Each commit needs a line "Signed-off-by: Your Name <you@example.com>" with
the address the commit is authored with. It certifies the Developer
Certificate of Origin (see CONTRIBUTING.md).

  The last commit:       git commit --amend --signoff --no-edit
  Several commits:       git rebase --signoff <base>
  From now on:           git commit -s
HELP
  exit 1
fi
echo "$count commit(s) checked, all signed off"
