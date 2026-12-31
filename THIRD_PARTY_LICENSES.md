# Third-party software

| Component | Version | Licence | Where |
|---|---|---|---|
| [FFmpeg](https://ffmpeg.org) | 9.1 | GPL-3.0 as built, see below | `deps/` |
| [x264](https://www.videolan.org/developers/x264.html), [x265](https://www.x265.org) | b35605ac, 4.1 | GPL-2.0-or-later | `deps/` |
| [SRT](https://github.com/Haivision/srt) | 1.5.7 | MPL-2.0 | `deps/` |
| [OpenSSL](https://www.openssl.org) | 3.5.10 | Apache-2.0 | `deps/` |
| [libxml2](https://gitlab.gnome.org/GNOME/libxml2), [zlib](https://zlib.net) | 2.12.9, 1.4 | MIT, zlib | `deps/` |
| [dav1d](https://code.videolan.org/videolan/dav1d), [SVT-AV1](https://gitlab.com/AOMediaCodec/SVT-AV1) | 1.5.1, 2.3.0 | BSD-2-Clause, BSD-3-Clause-Clear | `deps/` |
| [Qt](https://www.qt.io) (Core, Gui, Widgets, Network) | 6.4 or later | LGPL-3.0, as shared libraries | installed; in the packages in `bin/` or `lib/` and `plugins/` |
| [ICU](https://icu.unicode.org) and small libraries that Qt needs on Linux | of the distribution | Unicode-3.0, MIT, BSD and others | `lib/` of the Linux package |
| [ONVIF Media Signing Framework](https://github.com/onvif/media-signing-framework) | b2b4b8a7 | MIT | `third_party/onvif-media-signing` |
| [cpp-httplib](https://github.com/yhirose/cpp-httplib) | 0.18.3 | MIT | `third_party/cpp-httplib` |
| [miniaudio](https://miniaud.io) | 0.11.26 | MIT-0 or public domain | `third_party/miniaudio` |
| Header files of the [NDI](https://ndi.video) SDK | 6.3 | MIT, each file | `third_party/ndi` |
| [nlohmann/json](https://github.com/nlohmann/json) | 3.11.3 | MIT | `third_party/nlohmann` |
| [hls.js](https://github.com/video-dev/hls.js) | 1.5.17 | Apache-2.0 | `web/vendor` |

The licence texts of the libraries in `deps/` are in the folder `licenses` of the packages.

**Packages are subject to the GPL-3.0**, because the FFmpeg in `deps/` includes x264 and x265 and
is linked with OpenSSL 3. Whoever distributes them has to offer the source code as well. An FFmpeg
built without `--enable-gpl` and without x264 and x265 avoids that; cameras without H.264 or H.265
then need another H.264 encoder in FFmpeg.

**NDI®** is a registered trademark of Vizrt NDI AB. Only the header files are here. The library itself
is proprietary: users install it themselves, and the program loads it if it is there. The
header files point out that using them means agreeing to the licence of the SDK
(http://ndi.link/ndisdk_license), which also has rules for programs that use NDI, such as naming the trademark and a link to
https://ndi.video. Whoever distributes the program should read it.

**Changes to the ONVIF library**, marked with "Camera Relayer" in the source:

- `oms_openssl.c`: the hash OID, which OpenSSL allocates, was released with `free()`. On Windows,
  where OpenSSL can use another heap, this destroys the heap. It is now copied first.
- `oms_tlv.c`: the length of a field was written through a pointer of the wrong type. With GCC's
  `-O2`, certificates in signatures were not found.
- The threaded signing plugin was left out.
