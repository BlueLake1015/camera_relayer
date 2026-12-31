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

## Control

Below the live picture are the controls for what a camera can do:

- **Moving** over ONVIF: directions, zoom, home and saved positions, also with the arrow keys, `+`
  and `-` after a click on the picture. The relay stops the camera after 2.5 seconds if the program
  that moves it is not heard any more.
- **What the camera reports** over ONVIF, such as motion, tampering, digital inputs or crossed
  lines, is shown with the camera and in its events.
- **Sound and speaking**: hear the camera, and hold **Hold to speak** to speak through it. Sound goes
  to the camera over its RTSP address (ONVIF Profile T, "backchannel") as G.711 or AAC. One person at
  a time; the events say who. The sound of the camera is silent meanwhile, against echoes.

**Find cameras** fills in what is needed. For other cameras it is on the page **Control** of the camera's
settings; **Check** there asks the camera.

An access token only allows watching, unless **May move the cameras and speak through them** was chosen
for it. With such a token the page for browsers has the same controls, and another camera relayer
passes them on. Programs use, with the token as bearer token:

| | |
|---|---|
| `GET /control/<camera>?after=<id>&wait=<seconds>` | State and events after the one with this number; waits up to 20 seconds for one. Also with a token that only allows watching |
| `POST /control/<camera>` | `{"action":"move","x":0.5,"y":0,"zoom":0}` (-1 to 1, repeat it every second, or say how long with `"seconds"`, up to 60), `stop`, `home`, `goto` or `delete` with `preset`, `save` with `name` |
| `POST /control/<camera>/talk` | Begins speaking, answers with `session`. Then G.711 with 8 kHz as `audio/PCMA` or `audio/PCMU` to `.../talk/<session>`, `DELETE` ends it |
| `POST /speak/<camera>` | The same with WebRTC, as in WHIP |

## Video management systems

For a video management system or a recorder, the relay is an ONVIF device. It can be found by a search in
the network, or is entered by hand:

| | |
|---|---|
| Address | `http://<relay>:8899/onvif/device_service`, or `https://<relay>:8443/onvif/device_service` |
| User name | Any, for example `relay` |
| Password | An access token |

It has one video channel with one profile for each camera that the token allows. Some programs expect a
device of its own for every camera. For them there is `/onvif/camera/<camera>/device_service`, shown on the
page of the camera, or a token that only allows one camera.

- **Video**: RTSP over TCP or UDP, or RTSPS if the camera is encrypted, which is the default. Systems that
  do not know RTSPS often have "RTSP over HTTPS" as their encrypted way, which works as well. If a system
  has neither, switch off encryption for the cameras that it needs. Systems that check certificates have
  to trust the root certificate of the relay.
- **H.265** is in the newer media service (Media2) only: the older one has no name for it.
- **Pictures** as JPEG, moving, saved positions, home, and speaking through the camera. The last three
  need a token with **May move the cameras and speak through them**.
- **Events**: motion, tampering, inputs, crossed lines and more, under the usual topics, whatever the
  camera calls them. The loss of a camera's signal is reported as well.

The HTTP port 8899 only has ONVIF. The passwords are not sent over it, but names, events and movements can
be read by others in the network. If all systems know HTTPS, set the port to 0. The search can be switched
off in the settings, too. The relay only answers searches from the local network.

This was tested with independent ONVIF programs and against the official schemas, but not with the test
tool of ONVIF, so the relay does not claim conformance to a profile.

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

RTSP clients that only have fields for user and password: any user, and the token as password. RTSP can
also go through HTTP or HTTPS, at `/live/<camera>` on the ports 8899 and 8443
(`ffplay -rtsp_transport https`).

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
- ONVIF: events are fetched, from the camera and from the relay (pull point); the relay does not send them
  to an address. Object positions and other analytics data in the stream are not passed on. Video
  management systems cannot change codec, resolution or frame rate of a camera, and can only move it with a
  speed or to saved positions, not to coordinates.
- RTSPS carries the media inside of the encrypted connection. SRTP with keys from MIKEY, as ONVIF describes
  it for UDP, is not supported.
- Browsers only allow the microphone on pages with a trusted certificate.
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
| 8899 | ONVIF for video management systems (HTTP) | 3702/udp | Search for ONVIF devices |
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
| `unit` | SRTP against RFC 3711, signatures across key changes and with manipulated video, TLS key updates, stored secrets, input validation, DASH manifests, STUN against RFC 5769, WebRTC connections, ONVIF logins and filters |
| `e2e_chain` | One relay receives from another over all six protocols during changes of all keys |
| `e2e_players` | FFmpeg records every protocol across a key change, and the signatures of the recordings are checked |
| `e2e_inputs` | Unencrypted sources, refused access, revoked keys, restart |
| `e2e_cameras` | 26 simulated cameras: RTSP over UDP, multicast and HTTP, digest logins, MJPEG, FLV and TS over HTTP, UDP, SRT, HLS, DASH of another server in four forms, ONVIF |
| `e2e_webrtc` | WHIP from FFmpeg, WHIP and WHEP between relays, also with 3 % of the packets lost, signatures and sound afterwards, keys, refusals |
| `e2e_control` | A simulated camera is moved, reports events and hears a tone, directly, over WebRTC and through two relays; rights |
| `e2e_vms` | The relay as an ONVIF device: search, logins right, wrong and recorded, who sees what, video directly and through HTTP(S), pictures, moving, events, a lost camera, speaking, and another relay that takes the camera over ONVIF |
| `e2e_ui` | The interface, used like by a person: first start, search, control, speaking, cameras, live picture, keys, tokens, settings, connection over HTTPS |

## Source map

| | |
|---|---|
| [src/relay/Relay.cpp](src/relay/Relay.cpp) | Cameras, access, schedule of the keys, monitoring. Start here |
| [src/relay/SecureStage.cpp](src/relay/SecureStage.cpp) | From the camera to signed video in one form |
| [src/relay/Packager.cpp](src/relay/Packager.cpp) | HLS and DASH with changing keys |
| [src/relay/Upstream.cpp](src/relay/Upstream.cpp), [PushOutput.cpp](src/relay/PushOutput.cpp), [Rtp.cpp](src/relay/Rtp.cpp) | Input from another relay, output to other servers, SRTP |
| [src/relay/Dash.cpp](src/relay/Dash.cpp) | DASH manifests of other servers |
| [src/control/](src/control) | [Control.cpp](src/control/Control.cpp) moves a camera and receives its events, [Backchannel.cpp](src/control/Backchannel.cpp) brings sound to it, [Voice.cpp](src/control/Voice.cpp) somebody who speaks, [Remote.cpp](src/control/Remote.cpp) the same through another relay, [Onvif.cpp](src/control/Onvif.cpp) search for cameras |
| [src/onvif/](src/onvif) | The relay as an ONVIF device: [Server.cpp](src/onvif/Server.cpp) takes the requests, [Services.cpp](src/onvif/Services.cpp) answers them, [Access.cpp](src/onvif/Access.cpp) checks logins, [Events.cpp](src/onvif/Events.cpp) subscriptions, [Topics.cpp](src/onvif/Topics.cpp) names of events, [Announcer.cpp](src/onvif/Announcer.cpp) search in the network |
| [src/webrtc/](src/webrtc) | WebRTC: [Peer.cpp](src/webrtc/Peer.cpp) is one connection (ICE, DTLS, SRTP, lost packets), [Server.cpp](src/webrtc/Server.cpp) WHIP and WHEP for others, [Client.cpp](src/webrtc/Client.cpp) the same towards other servers |
| [src/security/](src/security) | Key intervals, certificates, ONVIF signatures, SRTP, encryption of the files |
| [src/http/WebServer.cpp](src/http/WebServer.cpp) | Interface for programs, HLS and DASH delivery, keys for receivers |
| [app/src/MainWindow.cpp](app/src/MainWindow.cpp), [Pages.cpp](app/src/Pages.cpp), [Dialogs.cpp](app/src/Dialogs.cpp) | The Qt interface |
| [app/src/ControlPanel.cpp](app/src/ControlPanel.cpp), [Audio.cpp](app/src/Audio.cpp) | Controls below the picture, loudspeaker and microphone |
| [app/src/Api.cpp](app/src/Api.cpp), [VideoView.cpp](app/src/VideoView.cpp) | Its connection to the relay and the live picture |
| [web/](web) | The same functions for a browser (plain JavaScript, no build step). `watch.html` is the live picture with the controls |
| [engine/](engine) | Stream hub and the RTMP, RTSP and SRT servers, taken from the MSP server and extended with TLS and changing keys |
| [third_party/](third_party) | [Licences](THIRD_PARTY_LICENSES.md) |
