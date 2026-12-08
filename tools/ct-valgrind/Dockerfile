# Linux image used to run the constant-time taint checks under Valgrind.
# Built for the host architecture (linux/arm64 on Apple Silicon, linux/amd64
# in CI), so that the binaries under test are native and Valgrind sees the
# real instruction stream the compiler produced for that target.
#
# Pinned by the digest of the multi-architecture index of rust:1.96-slim
# (resolved 2026-12-08), so that the image behind the evidence cannot change
# under the same tag. Change both deliberately, with the compiler version:
# docker buildx imagetools inspect rust:<version>-slim prints the digest.
FROM rust:1.96-slim@sha256:31ee7fc65186be7e0e0ccb3f2ca305f14e4739e7642a1ae65753aa5d7b874523

RUN apt-get update \
 && apt-get install --yes --no-install-recommends valgrind \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /work
