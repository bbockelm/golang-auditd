# Makefile for golang-auditd: the htcondor-auditd and htcondor-audit-bridge daemons and the htcondor-audit-query tool.
#
# `make build` builds auditd without its web interface's pages (it serves a placeholder; the API
# and MCP work). `make build-web` builds the web interface (needs node and npm) and embeds it.

GO      ?= go
BINDIR  ?= build
GOLANGCI_LINT ?= golangci-lint

BINARIES := htcondor-auditd htcondor-audit-query htcondor-audit-bridge

FRONTEND := web/frontend
WEBUI_DIST := web/ui/dist

.PHONY: all build build-web frontend frontend-test $(BINARIES) test test-short test-integration vet lint tidy clean

all: build

build: $(BINARIES)

$(BINARIES):
	$(GO) build -o $(BINDIR)/$@ ./cmd/$@

# The web interface's static export, copied where web/ui embeds it from.
frontend:
	cd $(FRONTEND) && npm ci && npm run build
	find $(WEBUI_DIST) -mindepth 1 ! -name .keep -delete
	cp -R $(FRONTEND)/out/. $(WEBUI_DIST)/

frontend-test:
	cd $(FRONTEND) && npm run typecheck && npm test

build-web: frontend
	$(GO) build -tags embed_frontend -o $(BINDIR)/htcondor-auditd ./cmd/htcondor-auditd
	$(GO) build -o $(BINDIR)/htcondor-audit-query ./cmd/htcondor-audit-query
	$(GO) build -o $(BINDIR)/htcondor-audit-bridge ./cmd/htcondor-audit-bridge

# The integration test skips unless it finds an htcondordb binary: set
# AUDITD_TEST_HTCONDORDB (a binary) or AUDITD_TEST_HTCONDORDB_SRC (a checkout).
test:
	$(GO) test -race ./...

test-short:
	$(GO) test -short -race ./...

test-integration:
	$(GO) test -race -count=1 -v ./integration/

vet:
	$(GO) vet ./...

lint: vet
	$(GOLANGCI_LINT) run ./...

tidy:
	$(GO) mod tidy

# Release packaging: the steps .github/workflows/release.yml and release-container.yml run.
#
#   make static    static, cgo-free linux/$(PKG_ARCH) binaries in $(BINDIR)/linux_$(PKG_ARCH), checked
#   make rpm       the htcondor-auditd and htcondor-audit-bridge RPMs in $(DISTDIR) (needs nfpm)
#   make image     the container image, tagged $(IMAGE)
#
# The web interface is built in when the tree has it (needs node and npm).
PKG_ARCH  ?= amd64
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
DISTDIR   ?= dist
NFPM      ?= nfpm
CONTAINER ?= docker
IMAGE     ?= golang-auditd:dev

.PHONY: static rpm image

static:
	packaging/build-frontend.sh
	GO=$(GO) packaging/build-binaries.sh linux $(PKG_ARCH) $(BINDIR)/linux_$(PKG_ARCH)

rpm: static
	NFPM=$(NFPM) packaging/build-rpm.sh $(BINDIR)/linux_$(PKG_ARCH) $(PKG_ARCH) $(VERSION) $(DISTDIR)

image:
	$(CONTAINER) build -t $(IMAGE) .

clean:
	rm -rf $(BINDIR) $(DISTDIR) packaging/staging
