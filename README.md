# Camera Relayer

Receives the streams of cameras and passes them on encrypted and signed, over RTSP, RTMP, SRT,
HLS, DASH, WebRTC and RTP. The encryption keys and the signing key are changed on a schedule while the
streams keep running. Setup and monitoring are done with a Qt application. Runs on Linux and
Windows.

![A camera in the interface](docs/interface.png)

```
 cameras                        ┌────────── camera-relayer ──────────┐             receivers
 RTSP  RTMP  SRT  RTP   ───────►│ one form ─► check ─► sign ─► encrypt │───────► players, recorders,
 HLS   DASH  HTTP  WebRTC       │ H.264/H.265  source   ONVIF   per    │         video management,
 another relay                  │                       SEI   protocol │         another relay
                                └──── settings · keys · tokens ────────┘
                                                  ▲ HTTPS
                                       camera-relayer-ui (Qt), here or on
                                       another computer
```

## Start

There are two programs. **`camera-relayer`** does the work. It has no window and does not need Qt,
so it also runs on a server or as a service. **`camera-relayer-ui`** is the interface for it.

**Linux** (x64, Ubuntu 24.04 or newer): unpack the package and start the interface.

```bash
tar xf camera-relayer-1.0.0-linux-x64.tar.gz
camera-relayer-1.0.0-linux-x64/bin/camera-relayer-ui
```

**Windows** (x64, 10 / Server 2019 or newer, with the
[Visual C++ runtime](https://aka.ms/vs/17/release/vc_redist.x64.exe)): unpack the package and start
`bin\camera-relayer-ui.exe`.

If no relay is running on the computer, the interface offers to start it, and signs in with the
password that a new relay makes for itself. Choose your own under **Settings > Change password**.
The relay goes on when the window is closed; **Relay > Stop relay** ends it.

Add a camera: **Find cameras** in its dialog searches the network for ONVIF cameras and fills in
the address of a stream. Create an access token for each receiver under **Keys and access**, and
copy the addresses from the page of the camera.

### As a service

So that it starts with the computer. On Windows, from a prompt with administrator rights:

```bat
bin\camera-relayer --install-service
sc start CameraRelayer
```

On Linux see [camera-relayer.service](deploy/camera-relayer.service). The password of a new relay is
in the file `first-password.txt` in its data folder; the interface finds it if you may read it.

### From another computer

Enter the name or address of the relay in the interface. It is reached over HTTPS, port 8443. The
first time, the interface shows the fingerprint of the relay's root certificate; compare it with
the one under **Keys and access** on the relay. After that only this relay is accepted under this
address. The live picture also needs port 8322 (RTSPS).

Without the interface, a browser shows the same functions at `https://<address>:8443`.

## Protection

| Protocol | Encryption | What happens when the key changes |
|---|---|---|
| RTSP | RTSPS: TLS 1.2 / 1.3, media only inside of the connection | New traffic keys in the open connection (TLS 1.3) |
| RTMP | RTMPS: TLS 1.2 / 1.3 | Same |
| SRT | AES-256 | Open connections renew their stream key about once per interval. New connections need the new passphrase; the old one is accepted for another minute if the stream id has `k=<old key number>` |
| HLS | AES-128, one key per interval | The playlist names the new key; players fetch it |
| DASH | Common Encryption (AES-128-CTR) with W3C Clear Key | A new Period with a new key id; players fetch its key |
| WebRTC | DTLS 1.2 and SRTP, keys agreed on for each connection | A connection cannot change its keys. It stays open until the change after the next one; players connect again before that. The page for browsers does so without a gap |
| RTP | SRTP, AES_CM_128_HMAC_SHA1_80 | New key and SSRC. Receivers need the new SDP file |

If a camera is encrypted, which is the default, its unencrypted outputs are refused. All keys are
derived from one random secret per camera and interval. The next one is prepared in advance, so
that another relay knows it before it is used.

- **Change key now** starts the next interval at once. Nobody is interrupted.
- **Revoke key** also throws away the prepared key and disconnects all receivers. Use it when a
  key, a passphrase or a token may be known to somebody else.

**Signatures** follow [ONVIF Media Signing](https://www.onvif.org/). They are part of the H.264 or
H.265 video, so they pass through every protocol, container and recording that does not
re-encode. The signing key is changed every 24 hours (configurable). Its certificate is in the
video and comes from the root certificate of the relay, which is all that a receiver has to trust.
The private key of an earlier interval no longer exists. To check a recording or a stream:

```bash
camera-relayer --verify recording.mp4 --root camera-relayer-root.pem
```

The live picture in the interface is checked as well, after its way through the network
(**Checked here** on the page of the camera).

The relay can also check signatures of its sources, and refuse to pass on a camera without a valid
one (**Signature of the source** in the camera's settings).

## Sources

| Source | |
|---|---|
| The relay connects to the camera | `rtsp(s)://` over TCP, UDP, multicast or an HTTP tunnel, `rtmp(s)://`, `srt://`, `http(s)://` with HLS, DASH, MJPEG, FLV or TS, MPEG-TS over `udp://` and `rtp://` (also multicast), WebRTC with `whep(s)://` |
| ONVIF cameras (Profiles S and T) | Found in the network of the relay, which then uses their RTSP address |
| The camera sends to the relay | RTMP(S), RTSP(S), SRT or WebRTC (WHIP) with a publish key |
| RTP packets | Described by an SDP, also SRTP with keys in the SDP |
| Another camera relayer | Any of the six protocols. Fetches the keys itself and follows their changes |

User and password go into the address, `rtsp://user:password@camera/...`. For servers that want a
token over WebRTC it is `wheps://:token@host/...`.

H.264 and H.265 are passed on as they are. Other video (MJPEG, MPEG-4 Part 2, AV1, VP8, ...) is
converted to H.264. Audio is passed on unchanged over RTSP and RTP. WebRTC gets Opus or G.711, the
other protocols AAC; what does not fit is converted.

## Receivers

**In a browser**, without any program and with much less delay than HLS or DASH: open the address
"Browser" from the page of the camera. The computer has to trust the root certificate of the relay,
or the relay needs a certificate of its own.

```bash
ffplay  -rtsp_transport tcp -ca_file root.pem "rtsps://relay:8322/live/gate?token=TOKEN"
ffplay  "srt://relay:9000?mode=caller&streamid=live/gate%3Ftoken%3DTOKEN&passphrase=PASSPHRASE"
```

WebRTC players use WHEP, `https://relay:8443/whep/<camera>`, with the access token as bearer token
or `?token=`. The header `Relay-Renew` in the answer says after how many seconds a new connection
gets the next key.

RTSP clients that only have fields for user and password: any user, and the token as password.

Programs that fetch keys themselves use `GET /api/pull/<camera>` with `Authorization: Bearer TOKEN`:
state, ports, and the keys `current`, `next` and `previous` with their times. HLS keys are at the
addresses in the playlist, Clear Key licenses at `/dash/<camera>/license`.

## Limits

- Signatures cover the pictures, not the audio and not the stream headers (SPS, PPS). This is how
  the standard and its reference library work.
- ONVIF allows one key per signed stream. At a change the relay closes the signed stream with a
  final signature and starts a new one at the same keyframe. `--verify` and other relays follow
  that. Other ONVIF validators have to be started again there; otherwise they report the change as
  an error.
- FFmpeg and players based on it cannot follow key changes in DASH. Browsers with dash.js can. Use
  HLS for the others, or change the keys of the camera by hand.
- SRTP does not transmit its rollover counter. A receiver other than this relay that starts more
  than 65,536 packets after a key change cannot decrypt until the next one.
- WebRTC cannot carry B-frames, and not every browser can play H.265. Such connections are refused
  with an explanation. The other protocols are not affected.
- WebRTC needs UDP port 8189 of the relay to be reachable, directly or by port forwarding with the
  outer address as **Public host name**. STUN and TURN servers are not used.
- DASH from other servers must not be encrypted, and must be divided into segments.
- Of ONVIF only the search, the stream addresses and the signatures are used: no camera movement, no
  events, no analytics data.
- The relay listens on IPv4.

## Files

Everything is in the data folder (`--data`, or the environment variable `CAMERA_RELAYER_DATA`; default `/var/lib/camera-relayer` for root,
`~/.local/share/camera-relayer`, or `C:\ProgramData\CameraRelayer`):

| | |
|---|---|
| `settings.json` | Configuration. Passwords, tokens and addresses in it are encrypted |
| `identity.json`, `keys/` | Certificates and keys, encrypted |
| `master.key` | Opens the others. Keep it out of ordinary backups, or give the key in the environment variable `RELAY_MASTER_KEY` (64 hex digits) and delete the file |
| `relay.log`, `crash.txt` | Log of the Windows service, call stack after a crash (Windows) |

Forgotten password: stop the relay and run `camera-relayer --set-password` with the same `--data`.

| Port | | Port | |
|---|---|---|---|
| 8443 | Interface, HLS, DASH, WHIP, WHEP, keys (HTTPS) | 1936 / 1935 | RTMPS / RTMP |
| 8090 | The same without TLS, only for this computer | 9000/udp | SRT |
| 8322 / 8554 | RTSPS / RTSP | 8189/udp | WebRTC |
| | | 20000-20999/udp | RTSP over UDP, only without encryption |

## Build

The libraries (FFmpeg 9.1, SRT, OpenSSL) are those of the MSP server, whose scripts build them
from source. `scripts/get_deps.sh` copies them from `../msp_project` into `deps/`.

```bash
sudo apt install build-essential cmake ninja-build python3 qt6-base-dev qt6-wayland
scripts/get_deps.sh
scripts/test.sh                 # build and test
scripts/package_linux.sh        # dist/camera-relayer-*-linux-x64.tar.gz
```

Without Qt: `cmake --preset linux -DRELAY_BUILD_UI=OFF` builds only the relay.

Windows with Visual Studio 2022 or 2026 and Qt 6.4 or later for MSVC (the newest one in `C:\Qt` is
used, another one with `-Qt <folder>`), on the computer itself or on another one over SSH:

```bat
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1 -VS 2022 -Test -Package
```
```bash
scripts/remote_windows.sh user@windows-pc ~/.ssh/key -VS 2022 -Test -Package
```

`cmake --preset vs2022 -DCMAKE_PREFIX_PATH=C:\Qt\6.8.3\msvc2022_64` creates a solution for Visual
Studio in `build-vs2022`. The preset `windows-cross` compiles the relay with MinGW on Linux.

The tests need Python 3 and take about a minute:

| Test | |
|---|---|
| `unit` | SRTP against RFC 3711, signatures across key changes and with manipulated video, TLS key updates, stored secrets, input validation, DASH manifests, STUN against RFC 5769, WebRTC connections |
| `e2e_chain` | One relay receives from another over all six protocols during changes of all keys |
| `e2e_players` | FFmpeg records every protocol across a key change, and the signatures of the recordings are checked |
| `e2e_inputs` | Unencrypted sources, refused access, revoked keys, restart |
| `e2e_cameras` | 26 simulated cameras: RTSP over UDP, multicast and HTTP, digest logins, MJPEG, FLV and TS over HTTP, UDP, SRT, HLS, DASH of another server in four forms, ONVIF |
| `e2e_webrtc` | WHIP from FFmpeg, WHIP and WHEP between relays, also with 3 % of the packets lost, signatures and sound afterwards, keys, refusals |
| `e2e_ui` | The interface, used like by a person: first start, cameras, live picture, keys, tokens, settings, connection over HTTPS |

## Source map

| | |
|---|---|
| [src/relay/Relay.cpp](src/relay/Relay.cpp) | Cameras, access, schedule of the keys, monitoring. Start here |
| [src/relay/SecureStage.cpp](src/relay/SecureStage.cpp) | From the camera to signed video in one form |
| [src/relay/Packager.cpp](src/relay/Packager.cpp) | HLS and DASH with changing keys |
| [src/relay/Upstream.cpp](src/relay/Upstream.cpp), [PushOutput.cpp](src/relay/PushOutput.cpp), [Rtp.cpp](src/relay/Rtp.cpp) | Input from another relay, output to other servers, SRTP |
| [src/relay/Dash.cpp](src/relay/Dash.cpp), [Onvif.cpp](src/relay/Onvif.cpp) | DASH manifests of other servers, search for ONVIF cameras |
| [src/webrtc/](src/webrtc) | WebRTC: [Peer.cpp](src/webrtc/Peer.cpp) is one connection (ICE, DTLS, SRTP, lost packets), [Server.cpp](src/webrtc/Server.cpp) WHIP and WHEP for others, [Client.cpp](src/webrtc/Client.cpp) the same towards other servers |
| [src/security/](src/security) | Key intervals, certificates, ONVIF signatures, SRTP, encryption of the files |
| [src/http/WebServer.cpp](src/http/WebServer.cpp) | Interface for programs, HLS and DASH delivery, keys for receivers |
| [app/src/MainWindow.cpp](app/src/MainWindow.cpp), [Pages.cpp](app/src/Pages.cpp), [Dialogs.cpp](app/src/Dialogs.cpp) | The Qt interface |
| [app/src/Api.cpp](app/src/Api.cpp), [VideoView.cpp](app/src/VideoView.cpp) | Its connection to the relay and the live picture |
| [web/](web) | The same functions for a browser (plain JavaScript, no build step). `watch.html` is the live picture alone |
| [engine/](engine) | Stream hub and the RTMP, RTSP and SRT servers, taken from the MSP server and extended with TLS and changing keys |
| [third_party/](third_party) | [Licences](THIRD_PARTY_LICENSES.md) |
