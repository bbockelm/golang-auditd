#!/bin/sh
# Turn a directory of prebuilt linux binaries into the htcondor-auditd and
# htcondor-audit-bridge RPMs with nfpm.
#
# Usage:
#   packaging/build-rpm.sh <bindir> <arch> <version> [outdir]
#
#   bindir   a linux build from packaging/build-binaries.sh: htcondor-auditd,
#            htcondor-audit-query and htcondor-audit-bridge
#   arch     amd64 | arm64 -- the RPM's architecture, which nfpm maps to
#            x86_64 / aarch64
#   version  a tag like v1.2.3, or a `git describe`; translated by
#            rpm-version.sh into an RPM Version and Release
#   outdir   where the .rpm files land (default: dist)
#
# Run from the repository root.
set -eu

bindir="${1:?usage: build-rpm.sh <bindir> <arch> <version> [outdir]}"
arch="${2:?usage: build-rpm.sh <bindir> <arch> <version> [outdir]}"
version="${3:?usage: build-rpm.sh <bindir> <arch> <version> [outdir]}"
outdir="${4:-dist}"

: "${NFPM:=nfpm}"
: "${PKG_MAINTAINER:=Brian Bockelman <bbockelm@morgridge.org>}"
: "${PKG_VENDOR:=golang-auditd}"

# contents.src in the nfpm files names this directory literally; nfpm globs
# that field without expanding variables, so the two have to agree.
stage=packaging/staging

command -v "${NFPM}" >/dev/null 2>&1 || {
	echo "nfpm not found. Build the pinned version:" >&2
	echo "  (cd .github/tools && GOWORK=off go build -o \"\$HOME/go/bin/nfpm\" github.com/goreleaser/nfpm/v2/cmd/nfpm)" >&2
	echo "or point NFPM at one you already have: NFPM=/path/to/nfpm $0 ..." >&2
	exit 1
}

bins="htcondor-auditd htcondor-audit-query htcondor-audit-bridge"
for b in ${bins}; do
	test -f "${bindir}/${b}" || { echo "no binary at ${bindir}/${b}" >&2; exit 1; }
done

# A package is the worst place to discover a cgo binary: it installs, and then
# fails on a host whose glibc differs from the builder's.
for b in ${bins}; do
	packaging/check-static.sh "${bindir}/${b}"
done

rm -rf "${stage}"
mkdir -p "${stage}"
for b in ${bins}; do
	cp "${bindir}/${b}" "${stage}/${b}"
	chmod 0755 "${stage}/${b}"
done

# nfpm writes --target as a FILE unless the path is an existing directory.
mkdir -p "${outdir}"

# Word splitting is the point: the script prints "<version> <release>".
# shellcheck disable=SC2046
set -- $(packaging/rpm-version.sh "${version}")
pkg_version="$1"
pkg_release="$2"

for pkg in htcondor-auditd htcondor-audit-bridge; do
	echo "Packaging ${pkg} ${pkg_version}-${pkg_release} (${arch})..."
	PKG_VERSION="${pkg_version}" PKG_RELEASE="${pkg_release}" PKG_ARCH="${arch}" \
	PKG_MAINTAINER="${PKG_MAINTAINER}" PKG_VENDOR="${PKG_VENDOR}" \
		"${NFPM}" package --config "packaging/nfpm-${pkg}.yaml" --packager rpm --target "${outdir}"
done

rm -rf "${stage}"
ls -1 "${outdir}"/*.rpm
