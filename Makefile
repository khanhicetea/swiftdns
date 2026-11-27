VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
TARGETS := darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64

.PHONY: build dist package test vet run clean

# Native binary for this machine.
build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/swiftdns ./cmd/swiftdns

# Cross-compiled binaries for every platform: bin/swiftdns-<os>-<arch>[.exe]
dist:
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; [ $$os = windows ] && ext=.exe; \
		echo "  $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o bin/swiftdns-$$os-$$arch$$ext ./cmd/swiftdns || exit 1; \
	done

# Release archives + checksums in dist/ (what CI uploads on a v* tag).
package: dist
	./scripts/package.sh $(VERSION)

test:
	go test -race ./...

# Vet every target OS, so platform-specific files stay compilable.
vet:
	@for t in $(TARGETS); do GOOS=$${t%/*} GOARCH=$${t#*/} go vet ./... || exit 1; done

# Run locally on a spare port (no root needed); see etc/dev.json.
run: build
	./bin/swiftdns -config etc/dev.json

clean:
	rm -rf bin dist
