#!/usr/bin/env bash
# Re-creates vectors/ from the pinned upstream commits recorded in
# vectors/PINS.txt. Run from anywhere inside the repository.
#
# The vendored copies in git are the source of truth for the test suite; this
# script exists so that anyone can check that they are byte-for-byte what
# upstream published, and to update the pins deliberately:
#
#   scripts/fetch-vectors.sh            # fetch into a temp dir and diff against vectors/
#   scripts/fetch-vectors.sh --update   # overwrite vectors/ with the fetched files
#
# One exception to "byte-for-byte": the SLH-DSA files are filtered (see
# filter_slhdsa below), because only the six SHAKE parameter sets are
# implemented and the rest is about two thirds of 133 MB. The filter is the
# only writer of those files, and the check applies it to upstream and
# compares the result. It needs python3 (standard library only), which every
# CI runner has; nothing else here does.
set -euo pipefail

root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
pins="$root/vectors/PINS.txt"
mode="${1:-check}"

pin() { awk -v repo="$1" '$1 == repo { print $2 }' "$pins"; }

acvp_sha="$(pin usnistgov/ACVP-Server)"
wycheproof_sha="$(pin C2SP/wycheproof)"
cctv_sha="$(pin C2SP/CCTV)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fetch() { # url destination
  mkdir -p "$(dirname "$2")"
  curl --silent --show-error --location --fail --output "$2" "$1"
}

acvp_sets=(
  SHA3-224-2.0 SHA3-256-2.0 SHA3-384-2.0 SHA3-512-2.0
  SHAKE-128-1.0 SHAKE-256-1.0 SHAKE-128-FIPS202 SHAKE-256-FIPS202
  ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 ML-KEM-encapDecap-FIPS203-tr1
  ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigGen-FIPS204-tr1 ML-DSA-sigVer-FIPS204
)
for set in "${acvp_sets[@]}"; do
  fetch "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$acvp_sha/gen-val/json-files/$set/internalProjection.json" \
        "$work/acvp/$set/internalProjection.json"
done
# SLH-DSA (FIPS 205). Upstream spells one file name with a capital I; the
# copy keeps upstream's spelling, which matters on case-sensitive file systems.
slhdsa_files=(
  SLH-DSA-keyGen-FIPS205/internalProjection.json
  SLH-DSA-keyGen-FIPS205-tr1/InternalProjection.json
  SLH-DSA-sigGen-FIPS205/internalProjection.json
  SLH-DSA-sigGen-FIPS205-tr1/internalProjection.json
  SLH-DSA-sigVer-FIPS205/internalProjection.json
  SLH-DSA-sigVer-FIPS205-tr1/internalProjection.json
)

# The vendored SLH-DSA files are upstream's with the `testGroups` array
# restricted to the groups whose `parameterSet` is one of the six SHAKE sets
# of FIPS 205 that crates/slhdsa implements (an allowlist; a parameter set
# the filter does not know stops the script). Every other member of the file
# and of each kept group is unchanged. The result is serialised as upstream
# serialises it (Python's json, two-space indentation, no ASCII escaping, no
# final newline) with LF line endings: the `-tr1` files come with CRLF, which
# .gitattributes would turn into LF in every checkout anyway. The filter
# first checks that this serialisation reproduces the whole upstream file
# byte for byte (after CRLF -> LF), so the kept groups are upstream's text.
# It prints, per file, the groups and cases upstream has per family of
# parameter sets and per dropped set; vectors/README.md records them.
filter_slhdsa() { # upstream-file destination name
  mkdir -p "$(dirname "$2")"
  python3 -I - "$1" "$2" "$3" <<'PY'
import json
import sys

KEEP = (
    "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
)
source, destination, name = sys.argv[1:4]
with open(source, "rb") as handle:
    raw = handle.read().replace(b"\r\n", b"\n")
data = json.loads(raw)


def serialise(value):
    return json.dumps(value, indent=2, ensure_ascii=False).encode("utf-8")


if serialise(data) != raw:
    sys.exit(f"{name}: re-serialising upstream does not reproduce it; review the filter")


def family(parameter_set):
    if parameter_set in KEEP:
        return "SHAKE (FIPS 205), kept"
    if parameter_set.endswith("-24"):
        return "-24 (SP 800-230 draft), dropped"
    if parameter_set.startswith("SLH-DSA-SHA2-"):
        return "SHA2 (FIPS 205), dropped"
    sys.exit(f"{name}: unknown parameter set {parameter_set}; decide whether to keep it")


families = {}
dropped = {}
for group in data["testGroups"]:
    parameter_set = group["parameterSet"]
    entry = families.setdefault(family(parameter_set), [0, 0])
    entry[0] += 1
    entry[1] += len(group["tests"])
    if parameter_set not in KEEP:
        dropped[parameter_set] = dropped.get(parameter_set, 0) + len(group["tests"])
data["testGroups"] = [g for g in data["testGroups"] if g["parameterSet"] in KEEP]
with open(destination, "wb") as handle:
    handle.write(serialise(data))
summary = "; ".join(f"{f}: {g} groups, {c} cases" for f, (g, c) in sorted(families.items()))
print(f"{name}: upstream {summary}")
print(f"{name}: dropped by set: " + ", ".join(f"{s} {c}" for s, c in sorted(dropped.items())))
PY
}

for file in "${slhdsa_files[@]}"; do
  fetch "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$acvp_sha/gen-val/json-files/$file" \
        "$work/upstream/$file"
  filter_slhdsa "$work/upstream/$file" "$work/acvp/$file" "$file"
done

for level in 512 768 1024; do
  for kind in test encaps_test keygen_seed_test semi_expanded_decaps_test; do
    fetch "https://raw.githubusercontent.com/C2SP/wycheproof/$wycheproof_sha/testvectors_v1/mlkem_${level}_${kind}.json" \
          "$work/wycheproof/mlkem_${level}_${kind}.json"
  done
done
for level in 44 65 87; do
  for kind in sign_seed_test sign_noseed_test verify_test; do
    fetch "https://raw.githubusercontent.com/C2SP/wycheproof/$wycheproof_sha/testvectors_v1/mldsa_${level}_${kind}.json" \
          "$work/wycheproof/mldsa_${level}_${kind}.json"
  done
done
fetch "https://raw.githubusercontent.com/C2SP/wycheproof/$wycheproof_sha/LICENSE" "$work/wycheproof/LICENSE"

cctv="https://raw.githubusercontent.com/C2SP/CCTV/$cctv_sha"
fetch "$cctv/ML-KEM/README.md" "$work/cctv/ML-KEM/README.md"
fetch "$cctv/ML-DSA/accumulated/README.md" "$work/cctv/ML-DSA/accumulated/README.md"
for level in 512 768 1024; do
  fetch "$cctv/ML-KEM/intermediate/ML-KEM-$level.txt" "$work/cctv/ML-KEM/intermediate/ML-KEM-$level.txt"
  fetch "$cctv/ML-KEM/strcmp/ML-KEM-$level.txt" "$work/cctv/ML-KEM/strcmp/ML-KEM-$level.txt"
  fetch "$cctv/ML-KEM/unluckysample/ML-KEM-$level.txt" "$work/cctv/ML-KEM/unluckysample/ML-KEM-$level.txt"
  fetch "$cctv/ML-KEM/modulus/ML-KEM-$level.txt.gz" "$work/cctv/ML-KEM/modulus/ML-KEM-$level.txt.gz"
  gunzip --keep "$work/cctv/ML-KEM/modulus/ML-KEM-$level.txt.gz"
done

if [ "$mode" = "--update" ]; then
  for dir in acvp wycheproof cctv; do
    rm -rf "${root:?}/vectors/$dir"
    cp -R "$work/$dir" "$root/vectors/$dir"
  done
  echo "vectors/ updated from the pins in vectors/PINS.txt; review the diff before committing."
else
  status=0
  for dir in acvp wycheproof cctv; do
    diff --recursive --brief "$work/$dir" "$root/vectors/$dir" || status=1
  done
  if [ "$status" -eq 0 ]; then
    echo "vectors/ matches upstream at the pinned commits (SLH-DSA through the filter above)."
  else
    echo "vectors/ differs from upstream at the pinned commits (see above)." >&2
  fi
  exit "$status"
fi
