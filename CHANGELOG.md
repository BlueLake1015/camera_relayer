# Changes

The newest version first. How to make a new one: [README.md](README.md#version).

## 1.1.0 (2026-12-31)

New:

- Sources: USB cameras and capture cards, GB/T 28181, NDI, WebRTC (WHIP and WHEP), RTSP multicast.
- Receivers: WebRTC, NDI, GB/T 28181 platforms, and video management systems, for which the relay is an ONVIF
  device.
- Search for ONVIF cameras in the network.
- Moving cameras, saved positions, events and two-way audio. Access tokens need an own permission for it.
- RTSP through HTTP and HTTPS.

Changed:

- DASH from other servers is read by the relay itself, no longer by FFmpeg.
- HLS and DASH segments have the exact length of their pictures.
- Small HTTP requests are answered without a delay of 40 ms.

## 1.0.0 (2026-12-30)

The first version: takes cameras over RTSP, RTMP, SRT, HLS, DASH and RTP and passes them on encrypted and
signed, with keys that change on a schedule. Qt interface and web page, Linux and Windows.
