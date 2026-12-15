# Reprodukovatelné sestavení (CRA): bez CGO, bez cest a build ID, verze z gitu.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -buildid= -X main.version=$(VERSION:v%=%)
GOFLAGS := -trimpath
export CGO_ENABLED := 0

# Podpis vydání (CRA, CONTIX ADR-182): soukromý klíč vydavatele mimo repozitář, veřejný v packaging/release.pub.
RELEASE_KEY ?= $(HOME)/.config/contix-release/release.key
RELEASE := go run ./cmd/contix-release
COMMIT_TIME := $(shell git log -1 --format=%cI 2>/dev/null)

.PHONY: build test vet dist sign verify release clean

build:
	go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/contix-agent ./cmd/contix-agent

test:
	go test ./...

vet:
	go vet ./...

# programy (Linux amd64/arm64, Windows amd64), SBOM (CycloneDX) ke každému a SHA256SUMS
dist:
	rm -rf dist
	GOOS=linux   GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/contix-agent-linux-amd64 ./cmd/contix-agent
	GOOS=linux   GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/contix-agent-linux-arm64 ./cmd/contix-agent
	GOOS=windows GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/contix-agent-windows-amd64.exe ./cmd/contix-agent
	$(RELEASE) sbom --version $(VERSION) $(if $(COMMIT_TIME),--timestamp $(COMMIT_TIME)) dist/contix-agent-linux-amd64 dist/contix-agent-linux-arm64 dist/contix-agent-windows-amd64.exe
	$(RELEASE) sums dist

# podpis SHA256SUMS klíčem vydavatele – jen čistý stav na tagu vX.Y.Z
sign:
	@echo "$(VERSION)" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$$' || { echo "podepisuje se jen tag vX.Y.Z bez změn (teď $(VERSION))"; exit 1; }
	$(RELEASE) sign --key $(RELEASE_KEY) dist

# podpis + otisk klíče uvedený v README (uživatelé ho porovnávají)
verify:
	$(RELEASE) verify --pub packaging/release.pub dist
	@grep -q "$$($(RELEASE) fingerprint --pub packaging/release.pub)" README.md || { echo "otisk klíče vydavatele chybí v README.md"; exit 1; }

release: dist sign verify

clean:
	rm -rf bin dist
