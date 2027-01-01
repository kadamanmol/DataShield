VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: test lint build-macos build-linux build-windows pkg

test:
	go test ./...

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...

# One unsigned binary per architecture (see README).
build-macos:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/datashield-agent-darwin-arm64 ./cmd/datashield-agent
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/datashield-agent-darwin-amd64 ./cmd/datashield-agent

# macOS installer package. Run it on a Mac: it needs lipo and pkgbuild (Xcode or the Command
# Line Tools). One universal agent binary, plus the Swift helpers when they were built (vision/,
# ml/; see their READMEs), installed to /Applications/DataShield Agent with no install scripts.
# Unsigned (see README, "Signing"). Each user then runs, without sudo:
#   "/Applications/DataShield Agent/datashield-agent" enroll --server URL --token TOKEN
#   "/Applications/DataShield Agent/datashield-agent" service install
PKG_NAME    := DataShield-Agent-$(VERSION).pkg
PKG_ROOT    := dist/pkgroot
PKG_ID      := dev.datashield.agent
PKG_INSTALL := /Applications/DataShield Agent
HELPERS     := datashield-vision datashield-ml
# The installer's version: x.y[.z] from a tag like v1.2.3, else 0.0.0.
PKG_VERSION ?= $(shell printf '%s\n' '$(VERSION)' | sed -n 's/^v\{0,1\}\([0-9]\{1,\}\.[0-9]\{1,\}\(\.[0-9]\{1,\}\)\{0,1\}\).*/\1/p' | grep . || echo 0.0.0)

pkg: build-macos
	mkdir -p "$(PKG_ROOT)"
	rm -f "dist/$(PKG_NAME)" "$(PKG_ROOT)/datashield-agent" $(foreach h,$(HELPERS),"$(PKG_ROOT)/$(h)")
	lipo -create -output "$(PKG_ROOT)/datashield-agent" dist/datashield-agent-darwin-arm64 dist/datashield-agent-darwin-amd64
	lipo "$(PKG_ROOT)/datashield-agent" -verify_arch arm64 x86_64
	@for h in $(HELPERS); do \
	  dir=$${h#datashield-}; found=""; \
	  for src in "dist/$$h" "$$h" "$$dir/.build/apple/Products/Release/$$h" "$$dir/.build/release/$$h"; do \
	    if [ -f "$$src" ] && [ -x "$$src" ]; then found="$$src"; break; fi; \
	  done; \
	  if [ -n "$$found" ]; then \
	    cp "$$found" "$(PKG_ROOT)/$$h" || exit 1; \
	    echo "pkg: including $$h from $$found ($$(lipo -archs "$$found"))"; \
	  else \
	    echo "pkg: $$h is not built; left out (see $$dir/README.md)"; \
	  fi; \
	done
	chmod 755 "$(PKG_ROOT)" "$(PKG_ROOT)"/*
	pkgbuild --root "$(PKG_ROOT)" --install-location "$(PKG_INSTALL)" \
	  --identifier "$(PKG_ID)" --version "$(PKG_VERSION)" --ownership recommended \
	  --filter '\.DS_Store$$' "dist/$(PKG_NAME)"
	@echo "Built dist/$(PKG_NAME): unsigned; installs to $(PKG_INSTALL)."

build-linux:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/datashield-agent-linux-amd64 ./cmd/datashield-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/datashield-agent-linux-arm64 ./cmd/datashield-agent

build-windows:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/datashield-agent-windows-amd64.exe ./cmd/datashield-agent
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/datashield-agent-windows-arm64.exe ./cmd/datashield-agent
