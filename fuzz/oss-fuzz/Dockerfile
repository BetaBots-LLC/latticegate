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

# The image OSS-Fuzz builds latticegate's fuzz targets in: projects/latticegate/
# Dockerfile in google/oss-fuzz (docs/fuzzing.md). The base image carries the
# latest nightly Rust and cargo-fuzz. It is named by tag, not digest: OSS-Fuzz
# requires the tag to match base_os_version in project.yaml and rebuilds
# against the current image (so OpenSSF Scorecard lists it as unpinned).
FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04
RUN git clone --depth 1 https://github.com/BetaBots-LLC/latticegate latticegate
WORKDIR $SRC/latticegate
COPY build.sh $SRC/
