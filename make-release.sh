#!/bin/bash
#
# Build the release asset for a tag: udpcast-<tag>.tar.gz and its .sha256.
#
# FOS (Buildroot/package/udpcast) and the fogproject installer
# (configureUDPCast) both download this asset, so they build the same source.
# Before this repository existed they carried two copies, and the copies
# drifted (fogproject#2181).
#
# git archive, so the asset cannot differ from the tag. The tree carries a
# pre-generated configure, so neither consumer needs autoconf. gzip -n keeps
# the timestamp out of the gzip header, so two builds of a tag give the same
# bytes and the published sha256 means something.
#
# Usage: ./make-release.sh <tag> [outdir]
#
set -euo pipefail

tag="${1:?usage: ${0##*/} <tag> [outdir]}"
out="$(cd "${2:-.}" && pwd)"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

git -C "$repo" rev-parse -q --verify "refs/tags/$tag" >/dev/null \
    || { echo "no such tag: $tag" >&2; exit 1; }

tarball="$out/udpcast-${tag}.tar.gz"
git -C "$repo" archive --format=tar --prefix="udpcast-${tag}/" "$tag" \
    | gzip -n -9 > "$tarball"
( cd "$out" && sha256sum "udpcast-${tag}.tar.gz" > "udpcast-${tag}.tar.gz.sha256" )

echo "$tarball"
