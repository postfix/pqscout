# Building & Releasing `pqscout`

`pqscout` is a pure-Go (`CGO_ENABLED=0`), single-binary CLI with minimal Go-only dependencies (`go.yaml.in/yaml/v3`, `codeberg.org/go-pdf/fpdf`, `golang.org/x/image`); Excel `.xlsx` and CycloneDX 1.6 CBOM writers use the Go standard library only.

## Prerequisites

- **Go 1.26+** (`go version`)
- `git` (and `tar`/`zip`/`sha256sum` if packaging release archives locally)

## Build from Source

```bash
git clone https://github.com/postfix/pqscout.git
cd pqscout

# Development static binary
CGO_ENABLED=0 go build -o bin/pqscout ./cmd/pqscout
./bin/pqscout --version

# Stripped release static binary with embedded version
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=v0.3.1" -o bin/pqscout ./cmd/pqscout
./bin/pqscout --version
```

## Local Verification & Tests

Run static analysis and the full offline race-detected test suite (in-process loopback TLS, QUIC, DTLS, OpenVPN, STARTTLS, SSH, UDP IKEv2/IKEv1, mock UDP DNS, and HTML/PDF/XLSX/CBOM/Markdown/JSON renderer tests):

```bash
go vet ./...
go test -count=1 -race -cover ./...
```

## Cross-Compilation (Linux, macOS, Windows)

Because `pqscout` uses zero CGO, any host can cross-compile static binaries for all supported platforms:

```bash
for entry in "linux amd64" "linux arm64" "darwin amd64" "darwin arm64" "windows amd64" "windows arm64"; do
  read -r GOOS GOARCH <<< "${entry}"
  BIN="pqscout"
  [[ "${GOOS}" == "windows" ]] && BIN="pqscout.exe"
  CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" \
    go build -trimpath -ldflags "-s -w -X main.version=v0.3.1" \
    -o "dist/${GOOS}-${GOARCH}/${BIN}" ./cmd/pqscout
done
```

## Creating a GitHub Release

Pushing a semantic version tag (`v*`) triggers [`.github/workflows/release.yml`](./.github/workflows/release.yml), which automatically:
1. Runs `go vet ./...` and `go test -count=1 -race -cover ./...`.
2. Cross-compiles static `CGO_ENABLED=0` binaries for Linux, macOS, and Windows (`amd64` + `arm64`).
3. Packages `.tar.gz` / `.zip` archives with `README.md` and `LICENSE`, and generates `SHA256SUMS.txt`.
4. Publishes the GitHub Release with auto-generated release notes.

```bash
git tag -a v0.3.1 -m "Release v0.3.1"
git push origin v0.3.1
```
