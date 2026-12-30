#!/usr/bin/env bash
# Puts the native libraries (FFmpeg 9.1, SRT, OpenSSL and what they need) into deps/.
# They are the ones the MSP server is built with; its scripts build them from source.
#
#   scripts/get_deps.sh [path to msp_project]      default: ../msp_project
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
msp="$(cd "${1:-$root/../msp_project}" && pwd)/third_party"

copy() {  # <source> <target>
  [ -f "$1/include/libavutil/ffversion.h" ] || { echo "missing: $1 (build it with the scripts of msp_project)" >&2; return 1; }
  grep -q '"9.1"' "$1/include/libavutil/ffversion.h" || { echo "$1 is not FFmpeg 9.1" >&2; return 1; }
  mkdir -p "$2"
  for d in include lib bin licenses; do
    rm -rf "${2:?}/$d"
    cp -a "$1/$d" "$2/$d"
  done
  echo "$2"
}

copy "$msp/install" "$root/deps/linux-x64"
rm -rf "$root"/deps/linux-x64/lib/{*.a,*.la,cmake,engines-3,ossl-modules}
copy "$msp/prebuilt/windows-x64" "$root/deps/windows-x64"
cp "$msp/prebuilt/windows-x64/BUILDINFO.txt" "$root/deps/windows-x64/"
