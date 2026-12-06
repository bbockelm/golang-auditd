# Makefile for golang-auditd: the htcondor-auditd and htcondor-audit-bridge daemons and the htcondor-audit-query tool.

GO      ?= go
BINDIR  ?= build
GOLANGCI_LINT ?= golangci-lint

BINARIES := htcondor-auditd htcondor-audit-query htcondor-audit-bridge

.PHONY: all build $(BINARIES) test test-short test-integration vet lint tidy clean

all: build

build: $(BINARIES)

$(BINARIES):
	$(GO) build -o $(BINDIR)/$@ ./cmd/$@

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

clean:
	rm -rf $(BINDIR)
