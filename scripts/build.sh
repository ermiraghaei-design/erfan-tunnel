#!/usr/bin/env bash
set -euo pipefail
mkdir -p dist
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags="-s -w" -o "dist/erfan-tunnel-linux-$arch" .
done
cd dist
sha256sum erfan-tunnel-linux-{amd64,arm64} > SHA256SUMS
sed -e "s/@AMD64@/$(awk 'NR==1{print $1}' SHA256SUMS)/" -e "s/@ARM64@/$(awk 'NR==2{print $1}' SHA256SUMS)/" ../install.sh > install.sh
bash -n install.sh
sha256sum install.sh >> SHA256SUMS
sha256sum --check SHA256SUMS
