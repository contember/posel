# The spike in one command: builds the binaries, then every test starts its own mocks and runs the binary against them.
# Needs Go 1.24 or newer (it fetches the toolchain it needs) and Node, whose TLS server can renegotiate.
export GOTOOLCHAIN = auto
PLAIN = -modfile=probe/without-caddy/posel.mod
# These are about Caddy itself.
CADDY_ONLY = TestNativeReload|TestCaddy|TestStockTransport

.PHONY: spike build test without-caddy latency
spike: build test without-caddy

build:
	go build -o bin/ ./cmd/...

test:
	go vet ./...
	go test ./... -count=1 -timeout 5m

# The same code and tests on plain net/http, see probe/without-caddy.
without-caddy:
	go build $(PLAIN) -o bin/without-caddy/ ./cmd/...
	POSEL_BIN=../bin/without-caddy go test ./e2e -count=1 -timeout 5m -skip '$(CADDY_ONLY)'

# Run it on cores nobody else uses.
latency: build
	POSEL_LATENCY=1 go test ./e2e -count=1 -run TestLatency -v
