#!/usr/bin/env bash
# Runs every cross-implementation check of latticegate-mlkem,
# latticegate-mldsa and latticegate-slhdsa and prints one matrix:
#
#   implementation x operation x parameter set:
#     "ok N"         agreed on N cases
#     "ok N +D doc"  agreed on N, differed on D in a way latticegate documents
#     "n/s"          the other implementation cannot express the operation
#     "DISAGREED"    a failure; the reproducing input is printed below the matrix
#
# Steps (see interop/README.md):
#   1. Rust oracles (RustCrypto, libcrux, fips203/fips204/fips205, aws-lc-rs)
#      and the accumulated known-answer digests, in interop/ (a standalone
#      package). The SLH-DSA suites run on a thread pool beside the others.
#   2. Go standard library crypto/mlkem and Cloudflare circl sign/slhdsa,
#      both directions, via interop/go.
#   3. Node.js node:crypto, both directions, via interop/node.
#   4. Tokens and JWKs across the four kits, every direction: latticegate-jose
#      (interop/src/tokens.rs), the Go module (interop/go-tokens, on go/),
#      the npm package (interop/node/tokens.mjs, on packages/latticegate/dist,
#      which `pnpm --filter latticegate build` makes) and the Python package
#      (interop/python/tokens.py, on bindings/python, installed into a
#      virtual environment here unless LATTICEGATE_INTEROP_PYTHON names an
#      interpreter that has it). Each emits keys (private and public AKP
#      JWKs, a JWK Set) and, per key, a valid access token and 19 mutations
#      of it with the error code a verifier must give; each of the other
#      three imports the keys and verifies every token.
#   5. The public API of the `latticegate` crate with its backend as the
#      implementation under test (the `backend` step, src/backend.rs): the
#      first-party backend by default. With LATTICEGATE_INTEROP_BACKEND=aws-lc
#      the AWS-LC backend (decision record 0016), and then only steps 4 and 5
#      run, the Rust side of step 4 signing and verifying in AWS-LC; steps 1
#      to 3 test the first-party primitives, which no backend changes.
#
# Case counts at LATTICEGATE_INTEROP_SCALE=1, per parameter set:
#   Rust oracles        ML-KEM 5000, ML-DSA 1000, SLH-DSA 40 per "f" set and
#                       4 per "s" set (an "s" signature takes about a second;
#                       one in-process SLH-DSA case signs 18 times)
#   latticegate -> Go/Node  ML-KEM 200, ML-DSA 100, SLH-DSA 8 per "f" set, 2 per "s" set
#   Go/Node -> latticegate  ML-KEM and ML-DSA 200, SLH-DSA 8 per "f" set, 2 per "s" set
#   Tokens              4 keys per ML-DSA parameter set and implementation, 20 tokens per key
#
# Environment:
#   LATTICEGATE_INTEROP_SCALE=N             multiply every case count by N (default 1)
#   LATTICEGATE_INTEROP_ACCUMULATED_MILLION=1  also run the 1 000 000-iteration digests
#   LATTICEGATE_INTEROP_SKIP="go node"      skip a toolchain that is not installed; "tokens" skips step 4
#   LATTICEGATE_INTEROP_ONLY=tokens         run step 4 only (CI job go / interop)
#   LATTICEGATE_INTEROP_BACKEND=aws-lc      the backend of latticegate in steps 4 and 5: native (default) or aws-lc
#   LATTICEGATE_INTEROP_PYTHON=python       a Python 3.11+ with the latticegate package installed
#                                           (default: build bindings/python into a venv with python3)
#   CARGO_TARGET_DIR                        default: target/interop
#
# Exit status: 0 if every comparison agreed, 1 on any disagreement, 2 if a
# step could not run (a build or emit failure, a crash, a comparison step
# that exited without writing its results file).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target/interop}"
RESULTS="$CARGO_TARGET_DIR/results"
SCALE="${LATTICEGATE_INTEROP_SCALE:-1}"
SKIP="${LATTICEGATE_INTEROP_SKIP:-}"
ONLY="${LATTICEGATE_INTEROP_ONLY:-}"
BIN="$CARGO_TARGET_DIR/release/latticegate-interop"

case "$SCALE" in
  '' | *[!0-9]* | 0) echo "LATTICEGATE_INTEROP_SCALE must be a positive integer" >&2; exit 2 ;;
esac
case "$ONLY" in
  '' | tokens) ;;
  *) echo "LATTICEGATE_INTEROP_ONLY must be empty or tokens" >&2; exit 2 ;;
esac

mkdir -p "$RESULTS"
rm -f "$RESULTS"/*.json "$RESULTS"/*.log

status=0

# A step that cannot disagree (build, emit): any non-zero status means it
# could not run.
must() {
  local name="$1"
  shift
  echo "== $name" >&2
  local rc=0
  "$@" >"$RESULTS/$name.log" 2>&1 || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "   step could not run (status $rc); log: $RESULTS/$name.log" >&2
    tail -20 "$RESULTS/$name.log" >&2
    exit 2
  fi
}

# A comparison step that writes the results file $2. Status 1 WITH that file
# written is a disagreement (recorded; the run goes on). Any other failure,
# including status 1 without a results file (an uncaught exception, a
# crash), means the step could not run.
compare() {
  local name="$1" out="$2"
  shift 2
  echo "== $name" >&2
  rm -f "$out"
  local rc=0
  "$@" >"$RESULTS/$name.log" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ] && [ -s "$out" ]; then
    return 0
  elif [ "$rc" -eq 1 ] && [ -s "$out" ]; then
    echo "   disagreement (details in the matrix below)" >&2
    status=1
  else
    echo "   step could not run (status $rc, results file ${out##*/} $( [ -s "$out" ] && echo written || echo missing )); log: $RESULTS/$name.log" >&2
    tail -20 "$RESULTS/$name.log" >&2
    exit 2
  fi
}

skipped() {
  case " $SKIP " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

BACKEND="${LATTICEGATE_INTEROP_BACKEND:-native}"
features=()
case "$BACKEND" in
  native) ;;
  # The AWS-LC backend of latticegate (and of latticegate-jose, for step 4).
  aws-lc) features=(--features backend-aws-lc) ;;
  *) echo "LATTICEGATE_INTEROP_BACKEND must be native or aws-lc" >&2; exit 2 ;;
esac

must build cargo build --release --locked --manifest-path "$ROOT/interop/Cargo.toml" ${features[@]+"${features[@]}"}

# Step 4: tokens and JWKs across latticegate-jose, the Go module, the npm package and the Python package.
tokens_step() {
  if skipped tokens; then
    echo "== tokens: skipped (LATTICEGATE_INTEROP_SKIP)" >&2
    return
  fi
  if ! command -v go >/dev/null 2>&1 || ! command -v node >/dev/null 2>&1; then
    echo "the token interop needs Go (1.27 or later; an older go fetches it) and Node.js 24 or later; install them or set LATTICEGATE_INTEROP_SKIP=tokens" >&2
    exit 2
  fi
  if [ ! -s "$ROOT/packages/latticegate/dist/node.js" ]; then
    echo "the token interop needs the npm package built: pnpm install && pnpm --filter latticegate build (or set LATTICEGATE_INTEROP_SKIP=tokens)" >&2
    exit 2
  fi
  local n=$((4 * SCALE)) producer checker
  local python="${LATTICEGATE_INTEROP_PYTHON:-}"
  if [ -z "$python" ]; then
    # The package from bindings/python, built by pip with maturin (and the
    # Rust toolchain this script already needs) into its own environment.
    must tokens-python-build sh -c "python3 -m venv '$CARGO_TARGET_DIR/python-interop' && '$CARGO_TARGET_DIR/python-interop/bin/python' -m pip install --quiet '$ROOT/bindings/python'"
    python="$CARGO_TARGET_DIR/python-interop/bin/python"
  fi
  must tokens-go-build sh -c "cd '$ROOT/interop/go-tokens' && go vet ./... && go build -buildvcs=false -o '$CARGO_TARGET_DIR/go-tokens' ."
  must tokens-emit-rust "$BIN" tokens emit "$RESULTS/tokens-rust.json" "$n"
  must tokens-emit-go "$CARGO_TARGET_DIR/go-tokens" emit "$RESULTS/tokens-go.json" "$n"
  must tokens-emit-typescript node "$ROOT/interop/node/tokens.mjs" emit "$RESULTS/tokens-typescript.json" "$n"
  must tokens-emit-python "$python" "$ROOT/interop/python/tokens.py" emit "$RESULTS/tokens-python.json" "$n"
  for producer in rust go typescript python; do
    for checker in rust go typescript python; do
      [ "$producer" = "$checker" ] && continue
      local out="$RESULTS/tokens-$producer-$checker.json"
      case "$checker" in
        rust) compare "tokens-$producer-$checker" "$out" "$BIN" tokens check "$RESULTS/tokens-$producer.json" "$out" ;;
        go) compare "tokens-$producer-$checker" "$out" "$CARGO_TARGET_DIR/go-tokens" check "$RESULTS/tokens-$producer.json" "$out" ;;
        typescript) compare "tokens-$producer-$checker" "$out" node "$ROOT/interop/node/tokens.mjs" check "$RESULTS/tokens-$producer.json" "$out" ;;
        python) compare "tokens-$producer-$checker" "$out" "$python" "$ROOT/interop/python/tokens.py" check "$RESULTS/tokens-$producer.json" "$out" ;;
      esac
    done
  done
}

token_matrix() {
  local results
  shopt -s nullglob
  results=("$RESULTS"/tokens-*-*.json)
  shopt -u nullglob
  if [ "${#results[@]}" -gt 0 ]; then
    echo >&2
    node "$ROOT/interop/node/tokens.mjs" matrix "${results[@]}"
  fi
}

if [ "$ONLY" = tokens ]; then
  tokens_step
  token_matrix
  echo "Backend of latticegate: $BACKEND. Case files and per-step results: $RESULTS" >&2
  exit "$status"
fi

if [ "$BACKEND" = aws-lc ]; then
  # Steps 4 and 5 only, with the AWS-LC backend (decision record 0016).
  tokens_step
  compare backend "$RESULTS/backend-check.json" "$BIN" backend --out "$RESULTS/backend-check.json"
  echo >&2
  rc=0
  "$BIN" matrix "$RESULTS/backend-check.json" || rc=$?
  if [ "$rc" -eq 1 ]; then
    status=1
  elif [ "$rc" -ne 0 ]; then
    exit 2
  fi
  token_matrix
  echo "Backend of latticegate: aws-lc. Case files and per-step results: $RESULTS" >&2
  exit "$status"
fi

compare rust "$RESULTS/rust.json" "$BIN" rust --out "$RESULTS/rust.json"
compare backend "$RESULTS/backend-check.json" "$BIN" backend --out "$RESULTS/backend-check.json"
must emit "$BIN" emit --out "$RESULTS/latticegate-cases.json"

if skipped go; then
  echo "== go: skipped (LATTICEGATE_INTEROP_SKIP)" >&2
elif ! command -v go >/dev/null 2>&1; then
  echo "go not found: install Go 1.26 (it fetches github.com/cloudflare/circl as pinned in interop/go/go.sum) or set LATTICEGATE_INTEROP_SKIP=go" >&2
  exit 2
else
  # -buildvcs=false: the program needs no version-control stamp, and Go does
  # not recognise the .git file of a git worktree (it would look for a
  # repository further up the tree and fail there).
  must go-build sh -c "cd '$ROOT/interop/go' && go vet ./... && go build -buildvcs=false -o '$CARGO_TARGET_DIR/go-interop' ."
  compare go-check "$RESULTS/go-check.json" "$CARGO_TARGET_DIR/go-interop" check "$RESULTS/latticegate-cases.json" "$RESULTS/go-check.json"
  must go-emit "$CARGO_TARGET_DIR/go-interop" emit "$RESULTS/go-cases.json" "$((200 * SCALE))" "$((8 * SCALE))" "$((2 * SCALE))"
  compare go-emitted "$RESULTS/go-emitted.json" "$BIN" check --input "$RESULTS/go-cases.json" --out "$RESULTS/go-emitted.json"
fi

if skipped node; then
  echo "== node: skipped (LATTICEGATE_INTEROP_SKIP)" >&2
elif ! command -v node >/dev/null 2>&1; then
  echo "node not found: install Node.js 24 or later or set LATTICEGATE_INTEROP_SKIP=node" >&2
  exit 2
else
  compare node-check "$RESULTS/node-check.json" node "$ROOT/interop/node/interop.mjs" check "$RESULTS/latticegate-cases.json" "$RESULTS/node-check.json"
  must node-emit node "$ROOT/interop/node/interop.mjs" emit "$RESULTS/node-cases.json" "$((200 * SCALE))" "$((8 * SCALE))" "$((2 * SCALE))"
  compare node-emitted "$RESULTS/node-emitted.json" "$BIN" check --input "$RESULTS/node-cases.json" --out "$RESULTS/node-emitted.json"
fi

tokens_step

echo >&2
shopt -s nullglob
rc=0
"$BIN" matrix "$RESULTS"/rust.json "$RESULTS"/*-check.json "$RESULTS"/*-emitted.json || rc=$?
if [ "$rc" -eq 1 ]; then
  status=1
elif [ "$rc" -ne 0 ]; then
  exit 2
fi
token_matrix
echo "Case files and per-step results: $RESULTS" >&2
exit "$status"
