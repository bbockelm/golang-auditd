# htcondor-auditd, htcondor-audit-query and htcondor-audit-bridge in a minimal
# runtime image, for running auditd where there is no RPM to install, such as
# Kubernetes.
#
# Build (or `make image`):
#   docker build -t golang-auditd .
#
# Configuration comes from the HTCondor configuration the daemon finds:
# _CONDOR_-prefixed environment variables, or a configuration mounted at
# /etc/condor/condor_config (or wherever CONDOR_CONFIG points). The image has
# none of its own, so nothing is half-configured by default. See the README's
# Container section.

# --- Stage 1: web interface ---
#
# Builds the static export when the tree has the web interface
# (web/frontend) and stages it in /out; otherwise /out is left empty and the
# binaries are built without it. Runs on the build platform: the export is
# the same files for every architecture.
FROM --platform=$BUILDPLATFORM node:25-alpine AS frontend

WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/root/.npm \
    sh packaging/build-frontend.sh \
 && mkdir -p /out \
 && if [ -d web/ui/dist ]; then cp -R web/ui/dist/. /out/; fi

# --- Stage 2: binaries ---
#
# Pinned to the build platform and cross-compiled with GOOS/GOARCH rather than
# emulated: a multi-arch buildx would otherwise run the arm64 compile under
# QEMU. BuildKit sets BUILDPLATFORM/TARGETOS/TARGETARCH itself, so a plain
# `docker build .` targets the host.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

# Download modules first so the layer caches unless go.mod/go.sum change.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
COPY --from=frontend /out/ ./web/ui/dist/

# The same script a release uses: static, cgo-free, -tags embed_frontend when
# the web interface was built, then packaging/check-static.sh on each binary.
# The runtime stage has a different libc from this one, so a cgo binary would
# build here and fail to exec there. The check reads `go version -m` and the
# ELF headers and never runs what it checks, so it is safe for a cross build.
RUN GOWORK=off packaging/build-binaries.sh "${TARGETOS}" "${TARGETARCH}" /out

# --- Stage 3: runtime ---
FROM alpine:3.24

# ca-certificates: the web interface's OpenID provider and the HTCondorDB
# connection verify TLS against the system roots.
#
# The condor user's home is HTCondor's LOCAL_DIR when nothing sets it, so
# LOG and SPOOL default to directories that exist and that it can write. uid
# 1000 so a Kubernetes fsGroup of 1000 makes mounted secrets readable, as for
# the htcondordb image.
# hadolint ignore=DL3018
RUN apk --no-cache add ca-certificates tzdata \
 && addgroup -g 1000 condor \
 && adduser -D -u 1000 -G condor -h /var/lib/condor condor \
 && mkdir -p /etc/condor/config.d /var/lib/condor/log /var/lib/condor/spool \
 && chown -R condor:condor /var/lib/condor

COPY --from=build /out/ /usr/local/bin/

USER condor
WORKDIR /var/lib/condor

ENTRYPOINT ["/usr/local/bin/htcondor-auditd"]
