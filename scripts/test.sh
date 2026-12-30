#!/usr/bin/env bash
# Builds and runs all tests on Linux. The groups run at the same time; about a minute.
set -euo pipefail
cd "$(dirname "$0")/.."
cmake --preset "${1:-linux}" >/dev/null
cmake --build --preset "${1:-linux}"
ctest --preset "${1:-linux}" -j 4
