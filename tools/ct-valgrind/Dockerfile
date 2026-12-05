# Linux image used to run the constant-time taint checks under Valgrind.
# Built for the host architecture (linux/arm64 on Apple Silicon, linux/amd64
# in CI), so that the binaries under test are native and Valgrind sees the
# real instruction stream the compiler produced for that target.
FROM rust:1.96-slim

RUN apt-get update \
 && apt-get install --yes --no-install-recommends valgrind \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /work
