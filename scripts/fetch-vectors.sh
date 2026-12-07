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
    echo "vectors/ matches upstream at the pinned commits."
  else
    echo "vectors/ differs from upstream at the pinned commits (see above)." >&2
  fi
  exit "$status"
fi
