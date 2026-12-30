#!/bin/bash
# Installs the pinned Goo compiler in .toolchain/goo, where the Makefile looks.
#
# The pin is the hash and not the version, because a release file can change.
# The proof that a service needs no allocator depends on what this compiler
# can optimise, so a new version is a change to review: update all three
# values, and run `make test`.
#
# Usage: scripts/fetch_goo.sh
set -euo pipefail

VERSION=0.1.0
# The commit that the tag v0.1.0 names, for a reader who wants the source.
COMMIT=15a85b656a9541d96eae55d83ed3fce637f9ba64
SHA256=672d284a9caf7931fb09746a8279c0a18d6cd49dbcbfbd38f320a1bb8a2c93b7

NAME="goo-${VERSION}-x86_64-unknown-linux-gnu"
URL="https://github.com/goo-lang/goolang/releases/download/v${VERSION}/${NAME}.tar.gz"
DEST="$(cd "$(dirname "$0")/.." && pwd)/.toolchain"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

curl --fail --silent --show-error --location --retry 3 -o "${work}/goo.tar.gz" "${URL}"
echo "${SHA256}  ${work}/goo.tar.gz" | sha256sum --check --quiet
tar -xzf "${work}/goo.tar.gz" -C "${work}"
test -x "${work}/${NAME}/bin/goo"

mkdir -p "${DEST}"
rm -rf "${DEST}/goo"
mv "${work}/${NAME}" "${DEST}/goo"
"${DEST}/goo/bin/goo" version | head -n 1
echo "Installed from commit ${COMMIT} in ${DEST}/goo"
