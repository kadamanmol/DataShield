VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: test lint build-macos build-linux build-windows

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

build-linux:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/datashield-agent-linux-amd64 ./cmd/datashield-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/datashield-agent-linux-arm64 ./cmd/datashield-agent

build-windows:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/datashield-agent-windows-amd64.exe ./cmd/datashield-agent
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/datashield-agent-windows-arm64.exe ./cmd/datashield-agent
