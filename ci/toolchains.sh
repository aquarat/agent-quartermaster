#!/bin/bash
# Install under a new directory. Checksums are pinned, not fetched alongside the archives.
set -eu -o pipefail
dest=$(realpath -m "${1:?toolchain directory required}")
case $(uname -m) in
  x86_64) goarch=amd64; bunarch=x64
    gohash=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
    bunhash=bf8ccbfb2b0b80159e0f9a6d15c55317add8077534dbc6130a3edb52fccb395c;;
  aarch64) goarch=arm64; bunarch=aarch64
    gohash=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb
    bunhash=baa6bb36f51d6e58561e02bbea825038a9df454f673d6d776e8bbf86f8c7850e;;
  *) exit 2;;
esac
mkdir "$dest" && cd "$dest" || exit 1
curl -fsSL --retry 3 "https://go.dev/dl/go1.27.5.linux-$goarch.tar.gz" -o go.tgz
curl -fsSL --retry 3 "https://github.com/oven-sh/bun/releases/download/bun-v1.4.4/bun-linux-$bunarch.zip" -o bun.zip
printf '%s  go.tgz\n%s  bun.zip\n' "$gohash" "$bunhash" | sha256sum -c -
# As root, tar would otherwise keep the archive's owners and modes.
tar xzf go.tgz --no-same-owner --no-same-permissions && unzip -q bun.zip
mkdir bin && mv "bun-linux-$bunarch/bun" bin/
rm go.tgz bun.zip
