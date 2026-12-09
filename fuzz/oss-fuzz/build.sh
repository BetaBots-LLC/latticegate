#!/bin/bash -eu
# Copyright 2026 The latticegate authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################

# Builds latticegate's fuzz targets (fuzz/fuzz_targets/*.rs, cargo-fuzz) and
# their seed corpora for OSS-Fuzz: projects/latticegate/build.sh in
# google/oss-fuzz (docs/fuzzing.md).

cd "$SRC/latticegate"

# The seed corpora, written by an ordinary program (not instrumented) from
# the vendored test vectors and from objects it makes with fixed keys.
env -u RUSTFLAGS -u CFLAGS -u CXXFLAGS \
  cargo run --release --locked --manifest-path fuzz/Cargo.toml \
  -p latticegate-fuzz-fixtures --bin seed-corpus -- "$WORK/seeds"

if [ "$SANITIZER" = "coverage" ]; then
  # As other Rust projects do: no debug assertions in the coverage build.
  export RUSTFLAGS="${RUSTFLAGS:-} -C debug-assertions=no"
  cargo fuzz build -O
else
  cargo fuzz build -O --debug-assertions
fi

for file in fuzz/fuzz_targets/*.rs; do
  target="$(basename "${file%.*}")"
  cp "fuzz/target/x86_64-unknown-linux-gnu/release/$target" "$OUT/"
  if [ -f "fuzz/dicts/$target.dict" ]; then
    cp "fuzz/dicts/$target.dict" "$OUT/"
  fi
  (cd "$WORK/seeds/$target" && zip -q -r "$OUT/${target}_seed_corpus.zip" .)
done
