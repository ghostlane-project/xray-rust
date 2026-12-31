#!/bin/sh
# Builds awg-peer to the path given, and leaves go.sum beside the sources.
set -eu
go mod tidy
go vet ./...
test -z "$(gofmt -l .)" || { gofmt -d .; exit 1; }
go build -trimpath -o "$1" .
echo "built $1"
