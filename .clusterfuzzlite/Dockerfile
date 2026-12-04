# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only

# ClusterFuzzLite build image. The OSS-Fuzz Go builder compiles the native
# Go fuzz targets with libFuzzer and the sanitizers; it is pinned by digest
# so a rebuilt tag cannot change what CI runs.
FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:e94852ea1a2ab50a3a817f26c5583c3cb891ae2a38f3dcff630fe7f787dbe2f0
COPY . $SRC/passmcp
WORKDIR $SRC/passmcp
COPY .clusterfuzzlite/build.sh $SRC/
