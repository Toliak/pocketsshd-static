GO ?= go
BIN := bin
BINARY := $(BIN)/pocketsshd

.PHONY: all build test test-race e2e lint verify check clean

all: build

build:
	@mkdir -p $(BIN)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '-s -w' -o $(BINARY) ./cmd/pocketsshd

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

e2e: build
	POCKETSSHD_E2E=1 $(GO) test -tags=e2e -count=1 ./e2e

lint:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	$(GO) vet ./...

verify: build
	@if command -v readelf >/dev/null 2>&1; then \
		if readelf -d $(BINARY) 2>/dev/null | grep -q NEEDED; then \
			echo "$(BINARY) is dynamically linked"; exit 1; \
		fi; \
	fi
	@echo "static build ok"

check: build
	@$(BINARY) version --json

clean:
	rm -rf $(BIN)
