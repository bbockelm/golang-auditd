#!/bin/sh
# Build every command static and cgo-free for one platform, the way a release
# does, and check the result.
#
# Usage: packaging/build-binaries.sh <goos> <goarch> <outdir>
#
# Writes <outdir>/htcondor-auditd, htcondor-audit-query and
# htcondor-audit-bridge. When the tree has the web interface (web/ui/embed.go),
# its static export must already be staged in web/ui/dist by
# packaging/build-frontend.sh; the binaries are then built with
# -tags embed_frontend. A tree with the interface's source and no staged export
# fails here, so a release cannot ship without it by accident.
#
# Run from the repository root.
set -eu

goos="${1:?usage: build-binaries.sh <goos> <goarch> <outdir>}"
goarch="${2:?usage: build-binaries.sh <goos> <goarch> <outdir>}"
outdir="${3:?usage: build-binaries.sh <goos> <goarch> <outdir>}"

: "${GO:=go}"

commands="htcondor-auditd htcondor-audit-query htcondor-audit-bridge"

tags=""
if [ -f web/ui/embed.go ]; then
	if [ ! -f web/ui/dist/index.html ]; then
		echo "build-binaries: web/ui/dist has no index.html; run packaging/build-frontend.sh first" >&2
		exit 1
	fi
	tags="embed_frontend"
fi

mkdir -p "${outdir}"
for cmd in ${commands}; do
	echo "build-binaries: ${goos}/${goarch} ${cmd}${tags:+ (-tags ${tags})}"
	CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
		"${GO}" build -trimpath -tags "${tags}" -ldflags "-s -w" \
		-o "${outdir}/${cmd}" "./cmd/${cmd}"
done

for cmd in ${commands}; do
	set -- "$@" "${outdir}/${cmd}"
done
shift 3
packaging/check-static.sh "$@"
