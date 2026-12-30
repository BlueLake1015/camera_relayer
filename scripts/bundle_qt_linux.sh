#!/usr/bin/env bash
# Puts Qt, which comes from the distribution, into a package folder: bundle_qt_linux.sh <folder>
# Left out is what every desktop has and what must fit to its graphics driver.
set -euo pipefail
stage="$1"
plugins="$(qmake6 -query QT_INSTALL_PLUGINS)"
skip='^(ld-linux|libc|libm|libdl|librt|libpthread|libresolv|libstdc\+\+|libgcc_s|libGL|libGLX|libEGL|libOpenGL|libGLdispatch|libdrm|libgbm|libX11|libX11-xcb|libXext|libxcb|libXau|libXdmcp|libbsd|libmd|libfontconfig|libfreetype|libharfbuzz|libexpat|libglib-2.0|libgthread-2.0|libdbus-1|libsystemd|libselinux|libmount|libblkid|libcap|libgcrypt|libgpg-error|liblzma|liblz4|libzstd|libuuid|libffi|libcom_err)\.so'

mkdir -p "$stage/plugins"
for p in platforms/libqxcb.so platforms/libqwayland-generic.so platforms/libqwayland-egl.so platforms/libqoffscreen.so tls/libqopensslbackend.so \
         wayland-shell-integration wayland-decoration-client wayland-graphics-integration-client platforminputcontexts; do
  [ -e "$plugins/$p" ] || continue
  mkdir -p "$stage/plugins/$(dirname "$p")"
  cp -rL "$plugins/$p" "$stage/plugins/$(dirname "$p")/"
done
printf '[Paths]\nPrefix=..\nPlugins=plugins\n' > "$stage/bin/qt.conf"

{ echo "$stage/bin/camera-relayer-ui"; find "$stage/plugins" -name '*.so'; } | xargs -n1 ldd | awk '$2 == "=>" && $3 ~ /^\// { print $1, $3 }' | sort -u |
  while read -r name path; do
    [[ "$name" =~ $skip ]] || [ -e "$stage/lib/$name" ] || cp -L "$path" "$stage/lib/$name"
  done
