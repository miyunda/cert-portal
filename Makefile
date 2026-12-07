BIN     := cert-portal
GOOS    ?= linux
GOARCH  ?= amd64
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
ARCHES  := amd64 arm64

.PHONY: build dist test clean

# Static binary for the target host; use `make GOARCH=arm64` for ARM.
build:
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN) .

# Release assets: one binary per arch, deploy files and SHA256SUMS (used by install.sh).
dist:
	rm -rf dist && mkdir -p dist
	for arch in $(ARCHES); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BIN)-linux-$$arch . || exit 1; \
	done
	cp deploy/cert-portal.service deploy/cert-portal.env.example install.sh dist/
	cd dist && shasum -a 256 * > SHA256SUMS

# Local end-to-end test against a fake OpenBao.
test:
	./test/e2e.sh

clean:
	rm -rf $(BIN) dist
