#!/bin/bash
set -e

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o vnmife-linux-amd64 ./cmd/vnmife
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o vnmife-linux-arm64 ./cmd/vnmife
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o vnmife-windows-amd64.exe ./cmd/vnmife
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -o vnmife-windows-arm64.exe ./cmd/vnmife
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o vnmife-darwin-arm64 ./cmd/vnmife
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -o vnmife-darwin-amd64 ./cmd/vnmife
