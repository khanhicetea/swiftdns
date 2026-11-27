VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test vet run clean

build:
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/swiftdns ./cmd/swiftdns

test:
	go test -race ./...

vet:
	go vet ./...

# Run locally on a spare port (no root needed); see etc/dev.json.
run: build
	./bin/swiftdns -config etc/dev.json

clean:
	rm -rf bin
