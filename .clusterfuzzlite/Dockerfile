# Pinned: the fuzzers run in ghcr.io/sjors/clusterfuzzlite-run-fuzzers, which is
# based on Ubuntu 20.04. Newer base-builder images are based on Ubuntu 24.04,
# and binaries built there need a newer glibc than the run image provides.
FROM gcr.io/oss-fuzz-base/base-builder@sha256:036f688603a7b11d4128d130af99beb83f492b791ff874d8567982e6e6b01601

RUN apt-get update && apt-get install -y \
  build-essential \
  cmake \
  git \
  ninja-build \
  pkgconf \
  python3 \
  zip \
  && rm -rf /var/lib/apt/lists/*

COPY . $SRC/sv2-tp
WORKDIR $SRC/sv2-tp
RUN rm -rf assets && \
  git clone --depth=1 https://github.com/sjors/sv2-tp-qa-assets assets && \
  rm -rf assets/.git
COPY .clusterfuzzlite/build.sh $SRC/
