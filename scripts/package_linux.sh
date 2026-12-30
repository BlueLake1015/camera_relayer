#!/usr/bin/env bash
# Makes dist/camera-relayer-<version>-linux-x64.tar.gz, which runs without installation.
# (Windows: scripts/build_windows.ps1 -Package)
set -euo pipefail
cd "$(dirname "$0")/.."
version="$(sed -n 's/^project(.*VERSION \([0-9.]*\).*/\1/p' CMakeLists.txt)"
name="camera-relayer-$version-linux-x64"
cmake --preset linux >/dev/null
cmake --build --preset linux
rm -rf "dist/$name"
cmake --install build --prefix "dist/$name" --strip >/dev/null
scripts/bundle_qt_linux.sh "dist/$name"
tar -C dist -czf "dist/$name.tar.gz" "$name"
ls -lh "dist/$name.tar.gz"
