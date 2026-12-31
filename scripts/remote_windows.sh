#!/usr/bin/env bash
# Builds on a Windows computer over SSH and fetches the package.
#
#   scripts/remote_windows.sh <user@host> [ssh key] [arguments of build_windows.ps1 ...]
#
# Uses only the folder C:\camera-relayer there. The libraries of deps/ are copied once. With
# -Package the archive is copied to dist/ here.
set -euo pipefail
cd "$(dirname "$0")/.."
host="$1"; shift
ssh=(ssh -o BatchMode=yes)
if [ $# -gt 0 ] && [ -f "$1" ]; then ssh+=(-i "$1"); shift; fi
remote() { "${ssh[@]}" "$host" "$@"; }

# Only what an interrupted run of this script may have left behind.
remote "powershell -NoProfile -Command \"Get-CimInstance Win32_Process | Where-Object { \$_.ExecutablePath -like 'C:\\camera-relayer\\*' } | ForEach-Object { Stop-Process -Force -Id \$_.ProcessId }\"" || true


remote 'if not exist C:\camera-relayer\deps mkdir C:\camera-relayer\deps'
if ! remote 'if exist C:\camera-relayer\deps\windows-x64\BUILDINFO.txt (exit 0) else (exit 1)'; then
  tar -C deps -czf - windows-x64 | remote 'tar -xzf - -C C:/camera-relayer/deps'
fi
# Files that were moved or deleted here must not stay there and be compiled.
remote 'for %d in (app cmake deploy docs engine scripts src tests third_party web) do @if exist C:\camera-relayer\%d rmdir /s /q C:\camera-relayer\%d'
tar -czf - --exclude=./.git --exclude='./build*' --exclude=./deps --exclude=./dist --exclude=__pycache__ . | remote 'tar -xzf - -C C:/camera-relayer'
remote "powershell -NoProfile -ExecutionPolicy Bypass -File C:/camera-relayer/scripts/build_windows.ps1 $*"
case " $* " in *" -Package "*)
  mkdir -p dist
  vs=2022; [[ " $* " == *" -VS 2026 "* ]] && vs=2026
  name="camera-relayer-$(sed -n 's/^project(.*VERSION \([0-9.]*\).*/\1/p' CMakeLists.txt)-win64.zip"
  remote "cd /d C:\\camera-relayer\\dist\\vs$vs && tar -cf - $name" | tar -xf - -C dist
  ls -lh "dist/$name" ;;
esac
