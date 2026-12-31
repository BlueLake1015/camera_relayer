"""End-to-end tests: e2e.py <camera-relayer> <sdk> <chain|players|inputs|cameras|webrtc|control|vms|gb28181|platforms|local|ui> [--keep]

  chain    relay B takes the pictures of relay A over all six protocols, while A changes its
           encryption keys every 10 seconds and its signing key twice
  players  FFmpeg as a player that knows nothing about this program
  inputs   unencrypted sources in all protocols, access control, revocation, restart
  webrtc   WHIP and WHEP with FFmpeg and between relays, also over a bad network
  control  moving a camera, its events, speaking through it, also through another relay
  vms      the relay as an ONVIF device: search, logins, streams, tunnels, moving, events, speaking
  gb28181  cameras and a recorder that register over GB/T 28181
  platforms  the relay as a device of GB/T 28181 platforms
  local    devices of this computer and NDI, with a device and an NDI library that are only simulated
  cameras  all other kinds of cameras: HTTP, UDP, multicast, tunnels, logins, foreign DASH, ONVIF
  ui       the Qt interface, used like by a person. Its pictures are kept with --keep

The groups are independent and take less than a minute each; ctest runs them at the same time.
"""
import base64, json, os, re, shutil, socket, ssl, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import cameras as simulated
import gb28181 as gb

for stream in (sys.stdout, sys.stderr):  # names of cameras do not fit into every console
    stream.reconfigure(encoding="utf-8", errors="replace")
program, sdk, group = str(Path(sys.argv[1]).resolve()), Path(sys.argv[2]).resolve(), sys.argv[3]
EXE = ".exe" if os.name == "nt" else ""
FFMPEG = str(sdk / "bin" / f"ffmpeg{EXE}")
ENV = dict(os.environ, LD_LIBRARY_PATH=str(sdk / "lib"))
WEB = Path(__file__).resolve().parent.parent / "web"
# FFmpeg on Windows does not get from an IPv6 address without a listener to the IPv4 one.
HOST = "127.0.0.1" if os.name == "nt" else "localhost"
PROTOCOLS = ["rtsp", "rtmp", "srt", "hls", "dash", "rtp"]

tmp = Path(tempfile.mkdtemp(prefix=f"camera-relayer-{group}-"))
processes, failures = [], []
lock = threading.Lock()


def check(ok, text):
    with lock:
        print(("ok    " if ok else "FAIL  ") + text, flush=True)
        if not ok:
            failures.append(text)
    return ok


def together(*functions):
    """Runs functions at the same time. An exception counts as a failure of that function."""
    with ThreadPoolExecutor(len(functions)) as pool:
        for f, r in [(f, pool.submit(f)) for f in functions]:
            try:
                r.result()
            except Exception as e:
                check(False, f"{getattr(f, '__name__', f)}: {type(e).__name__} {e}")


def tcp_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def free_ports():
    return dict(zip(["http", "https", "rtsp", "rtsps", "rtmp", "rtmps", "srt", "webrtc", "onvif", "sip"], tcp_ports(10)))


def fragment_time(data):
    """Decode time of a fragmented MP4 segment: moof/traf/tfdt."""
    at, end = 0, len(data)
    while at < end:
        size, kind = int.from_bytes(data[at:at + 4], "big"), data[at + 4:at + 8]
        if kind in (b"moof", b"traf"):
            at += 8
        elif kind == b"tfdt":
            return int.from_bytes(data[at + 12:at + 20], "big")
        else:
            at += size


def udp_block(n):
    """First of n consecutive UDP ports. Every group searches in its own range."""
    first = 20000 + 1100 * ["chain", "players", "inputs", "ui", "cameras", "webrtc", "control", "vms", "local", "gb28181", "platforms"].index(group)
    for base in range(first, first + 1100, n):
        block = []
        try:
            for i in range(n):
                block.append(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                block[-1].bind(("0.0.0.0", base + i))
            return base
        except OSError:
            continue
        finally:
            for s in block:
                s.close()
    raise RuntimeError("no free UDP ports")


class Relay:
    def __init__(self, name, roots="", discovery=False, env=None, **server):
        self.name, self.dir, self.env = name, tmp / name, dict(ENV, **(env or {}))
        self.dir.mkdir()
        self.ports = free_ports()
        (self.dir / "settings.json").write_text(json.dumps({"server": {
            "name": name, "public_host": "localhost", "bind": "127.0.0.1", "ports": self.ports, "trusted_roots": roots, "log_level": "debug", "discovery": discovery, **server}}))
        subprocess.run([program, "--set-password", "--data", str(self.dir)], input=b"test password\n", check=True, env=ENV, stdout=subprocess.DEVNULL)
        self.log = open(tmp / f"{name}.log", "wb")
        self.start()

    def start(self):
        self.process = subprocess.Popen([program, "--data", str(self.dir), "--web", str(WEB)], stdout=self.log, stderr=self.log, env=self.env)
        processes.append(self.process)
        self.cookie = ""
        for _ in range(100):
            try:
                self.root = urllib.request.urlopen(f"http://127.0.0.1:{self.ports['http']}/root.pem", timeout=2).read().decode()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError(f"relay {self.name} does not start")
        self.rootfile = tmp / f"{self.name}-root.pem"
        self.rootfile.write_text(self.root)
        self.tls = ssl.create_default_context(cadata=self.root)
        status, _, headers = self.request("POST", "/api/login", {"password": "test password"})
        assert status == 200
        self.cookie = headers["Set-Cookie"].split(";")[0]

    def request(self, method, path, body=None, headers=None, cookie=True):
        h = dict(headers or {})
        if cookie and self.cookie:
            h["Cookie"] = self.cookie
        data = None
        if body is not None:
            data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        request = urllib.request.Request(f"https://{HOST}:{self.ports['https']}{path}", data, h, method=method)
        try:
            with urllib.request.urlopen(request, timeout=15, context=self.tls) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers

    def api(self, method, path, body=None):
        status, data, _ = self.request(method, path, body)
        if status not in (200, 201):
            raise RuntimeError(f"{method} {path}: {status} {data.decode()}")
        return json.loads(data)

    def add(self, id, input, security=None, **more):
        self.api("POST", "/api/cameras", {"id": id, "name": id, "input": input, "security": security or {}, **more})

    def cameras(self):
        return {c["id"]: c for c in self.api("GET", "/api/status")["cameras"]}

    def wait(self, ids, seconds=15):
        """Until all cameras are live. Stops the test if one is not: nothing else could work."""
        end = time.time() + seconds
        while time.time() < end and any(self.cameras()[i]["state"] != "live" for i in ids):
            time.sleep(0.25)
        cams = self.cameras()
        good = [check(cams[i]["state"] == "live", f"relay {self.name}: '{i}' is {cams[i]['state']} {[t['codec'] for t in cams[i].get('tracks', [])]} {cams[i].get('error', '')}") for i in ids]
        if not all(good):
            raise RuntimeError("cameras are missing")

    def token(self, *cameras, name="test", control=False):
        return self.api("POST", "/api/tokens", {"name": name, "cameras": list(cameras), "control": control})["secret"]

    def ask(self, method, path, body=None, token="", kind="application/json"):
        """Like a receiver: status and answer."""
        data = body if isinstance(body, bytes) else None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"https://{HOST}:{self.ports['https']}{path}", data, {"Authorization": "Bearer " + token, "Content-Type": kind}, method=method)
        try:
            with urllib.request.urlopen(request, timeout=20, context=self.tls) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")


def ffmpeg(*args, env=ENV):
    p = subprocess.Popen([FFMPEG, "-v", "error", "-nostdin", *map(str, args)], env=env, stderr=subprocess.PIPE, stdout=subprocess.PIPE)
    processes.append(p)
    return p


def fails(p, seconds=20):
    try:
        return p.wait(timeout=seconds) != 0
    except subprocess.TimeoutExpired:
        p.kill()
        return True


def camera(url, video, audio, *output):
    return ffmpeg(*picture(video, audio), *output, url)


def picture(video, audio="aac"):
    """FFmpeg options for a live test picture with a tone."""
    codec = {"h264": ["-c:v", "libx264", "-preset", "ultrafast", "-tune", "zerolatency", "-g", "25", "-b:v", "800k"],
             "h264b": ["-c:v", "libx264", "-preset", "veryfast", "-bf", "2", "-g", "25", "-b:v", "800k"],
             "h265": ["-c:v", "libx265", "-preset", "ultrafast", "-x265-params", "log-level=error:keyint=25:min-keyint=25:bframes=0"],
             # RTP only transports JPEG with the standard Huffman tables.
             "mjpeg": ["-c:v", "mjpeg", "-huffman", "default", "-q:v", "6", "-pix_fmt", "yuvj420p"],
             "mpeg4": ["-c:v", "mpeg4", "-g", "25", "-b:v", "800k"],
             "av1": ["-c:v", "libsvtav1", "-preset", "12", "-g", "25", "-svtav1-params", "pred-struct=1"]}[video]
    sound = {"aac": ["-c:a", "aac", "-ar", "48000"], "alaw": ["-c:a", "pcm_alaw", "-ar", "8000", "-ac", "1"], "opus": ["-c:a", "opus", "-strict", "-2", "-ar", "48000", "-ac", "2"], "": []}[audio]
    tone = ["-re", "-f", "lavfi", "-i", "sine=440:r=48000"] if audio else []
    return ["-re", "-f", "lavfi", "-i", "testsrc2=s=640x360:r=25", *tone, "-pix_fmt", "yuv420p", *codec, *sound]


def rtmp_camera(relay, id, video="h264b", s=""):
    camera(f"rtmp{s}://127.0.0.1:{relay.ports['rtmp' + s]}/live/{id}?key={id}key", video, "aac", *(["-ca_file", relay.rootfile] if s else []), "-f", "flv")


def rtsp_camera(relay, id, video, s=""):
    return camera(f"rtsp{s}://127.0.0.1:{relay.ports['rtsp' + s]}/live/{id}?key={id}key", video, "alaw", *(["-ca_file", relay.rootfile] if s else []), "-f", "rtsp", "-rtsp_transport", "tcp")


def srt_camera(relay, id, video):
    camera(f"srt://127.0.0.1:{relay.ports['srt']}?mode=caller&passphrase=camera%20passphrase&pbkeylen=16&streamid=publish:live/{id}?key={id}key",
           video, "aac", "-f", "mpegts")


def push_input(id, **more):
    return {"type": "push", "publish_key": id + "key", **more}


FAST = {"encrypt": True, "rotate_seconds": 10, "sign": "relay"}


def elementary(codec):
    """Pictures for gb.Camera"""
    options = picture(codec, "")
    name = {"h264": "h264", "h265": "hevc"}[codec]
    return gb.Video(ffmpeg(*options, "-bsf:v", f"{name}_metadata=aud=insert", "-f", name, "-"), codec)


def until(fn, seconds=10):
    end = time.time() + seconds
    while not (x := fn()) and time.time() < end:
        time.sleep(0.1)
    return x


# ---------------------------------------------------------------- relay to relay
def chain():
    a = Relay("a")
    b = Relay("b", roots=a.root)
    udp = udp_block(4)
    a.add("gate", push_input("gate"), FAST, push=[{"id": "tob", "url": f"rtp://127.0.0.1:{udp}"}])
    a.add("hall", push_input("hall", publish_passphrase="camera passphrase"), FAST)
    a.add("jpeg", push_input("jpeg"), FAST)
    rtmp_camera(a, "gate")
    srt_camera(a, "hall", "h265")
    rtsp_camera(a, "jpeg", "mjpeg")
    a.wait(["gate", "hall", "jpeg"])
    token = a.token()
    strict = {"encrypt": True, "rotate_seconds": 10, "sign": "keep", "verify": "require"}
    sources = {"r-" + p: ("gate", p) for p in PROTOCOLS} | {"r-hevc-dash": ("hall", "dash"), "r-hevc-srt": ("hall", "srt"), "r-hevc-hls": ("hall", "hls"), "r-jpeg": ("jpeg", "rtsp")}
    for id, (cam, protocol) in sources.items():
        b.add(id, {"type": "relay", "url": f"https://{HOST}:{a.ports['https']}", "camera": cam, "token": token, "protocol": protocol,
                   "rtp_port": udp if protocol == "rtp" else 0}, strict)
    b.wait(sources)
    mark = max(e["id"] for e in b.api("GET", "/api/status")["events"])
    epoch = a.cameras()["gate"]["keys"]["current"]["id"]
    for _ in range(2):
        time.sleep(11)
        a.api("POST", "/api/signing/key", {})
    time.sleep(11)
    changes = a.cameras()["gate"]["keys"]["current"]["id"] - epoch
    check(changes >= 3, f"{changes} encryption key changes")
    status = b.api("GET", "/api/status")
    problems = [f"{e['camera']}: {e['text']}" for e in status["events"] if e["id"] > mark and e["level"] != "info"]
    for c in status["cameras"]:
        sig = c.get("source_signature") or {}
        mine = [p for p in problems if p.startswith(c["id"] + ":")]
        check(c["state"] == "live" and not mine and c["fps"] > 20 and sig.get("state") == "valid" and sig["invalid"] == 0 and sig["incomplete"] == 0 and sig["key_changes"] == 2,
              f"'{c['id']}' {c['state']}, {c.get('fps')} fps, signature {sig.get('state')}: {sig.get('valid')} valid, {sig.get('invalid')} changed, "
              f"{sig.get('incomplete')} incomplete, {sig.get('key_changes')} new signing keys {c.get('error', '')} {mine}")
    c = a.cameras()["jpeg"]
    check(c["converted"] and c["audio_converted"], "MJPEG and G.711 are converted")

    a.api("POST", "/api/cameras/gate/keys", {"revoke": True})
    start = time.time()
    back = {}
    time.sleep(1.5)
    while time.time() < start + 12 and len(back) < len(PROTOCOLS):
        cams = b.cameras()
        for p in PROTOCOLS:
            if cams["r-" + p]["state"] == "live":
                back.setdefault(p, time.time() - start)
        time.sleep(0.25)
    check(len(back) == len(PROTOCOLS), "after the keys were revoked relay B goes on: " + ", ".join(f"{p} {s:.1f} s" for p, s in back.items()))


# ---------------------------------------------------------------- FFmpeg as player
def players():
    a = Relay("a")
    udp = udp_block(4)
    a.add("gate", push_input("gate"), FAST, push=[{"id": "ff", "url": f"rtp://127.0.0.1:{udp}"}])
    a.add("yard", push_input("yard"), FAST)
    rtmp_camera(a, "gate", s="s")  # these cameras send over TLS
    rtsp_camera(a, "yard", "h264", s="s")  # RTSP has no decode times: FFmpeg could not copy B-frames
    a.wait(["gate", "yard"])
    token = a.token()
    tls = ["-ca_file", a.rootfile]
    trust = dict(ENV, SSL_CERT_FILE=str(a.rootfile))  # playlists do not pass -ca_file on

    def record(name, seconds, *args, env=ENV):
        file = tmp / name
        p = ffmpeg(*args, "-t", seconds, "-map", "0:v", "-map", "0:a?", "-c", "copy", file, env=env)
        try:
            err = p.communicate(timeout=seconds + 20)[1].decode()
        except subprocess.TimeoutExpired:
            p.kill()
            err = "timeout"
        if not file.exists() or not file.stat().st_size:
            return False, err[-300:]
        v = subprocess.run([program, "--verify", str(file), "--root", str(a.rootfile), "--quiet"], env=ENV, capture_output=True, text=True, timeout=30)
        return v.returncode == 0, (v.stdout + v.stderr).strip()

    def rtsps():
        good, text = record("rtsps.mkv", 14, "-rtsp_transport", "tcp", *tls, "-i", f"rtsps://{HOST}:{a.ports['rtsps']}/live/yard?token={token}")
        check(good, f"RTSPS across a key change: {text}")

    def rtmps():
        good, text = record("rtmps.flv", 14, *tls, "-i", f"rtmps://{HOST}:{a.ports['rtmps']}/live/gate?token={token}")
        check(good, f"RTMPS across a key change: {text}")

    def srt():
        keys = json.loads(a.request("GET", "/api/pull/gate", headers={"Authorization": "Bearer " + token}, cookie=False)[1])["keys"]["current"]
        good, text = record("srt.ts", 14, "-i", f"srt://127.0.0.1:{a.ports['srt']}?mode=caller&streamid=live/gate?token={token}&passphrase={keys['srt_passphrase']}")
        check(good, f"encrypted SRT across a key change: {text}")

    def hls():
        good, text = record("hls.ts", 14, "-i", f"https://{HOST}:{a.ports['https']}/hls/gate/index.m3u8?token={token}", env=trust)
        check(good, f"HLS with AES-128 across a key change: {text}")
        lines = a.request("GET", f"/hls/gate/index.m3u8?token={token}", cookie=False)[1].decode().splitlines()
        check(len([l for l in lines if l.startswith("#EXT-X-KEY")]) >= 2, "the playlist names several keys")
        raw = a.request("GET", "/hls/gate/" + next(l for l in lines if l.startswith("seg-")), cookie=False)[1]
        check(raw[0] != 0x47 or raw[188] != 0x47, "segments are encrypted")

    def dash():
        time.sleep(11)
        mpd = a.request("GET", f"/dash/gate/manifest.mpd?token={token}", cookie=False)[1].decode()
        kids = sorted({x.split('"')[0].replace("-", "") for x in mpd.split('default_KID="')[1:]})
        # The clock in the segments has to go on across key changes: browsers rely on it, FFmpeg does not.
        worst, periods = 0, 0
        for period in mpd.split("<Period ")[1:]:
            periods += 1
            for part in period.split("<AdaptationSet ")[1:]:
                value = lambda name: part.split(f'{name}="')[1].split('"')[0]
                media = value("media").replace("$RepresentationID$", value("contentType")).replace("$Number$", value("startNumber")).replace("&amp;", "&")
                clock = fragment_time(a.request("GET", "/dash/gate/" + media, cookie=False)[1])
                worst = max(worst, abs(clock - int(value("S t"))) / int(value("timescale")))
        check(periods >= 2 and worst < 0.2, f"DASH segments of {periods} periods agree with the manifest within {worst:.3f} s")
        body = {"kids": [base64.urlsafe_b64encode(bytes.fromhex(k)).decode().rstrip("=") for k in kids], "type": "temporary"}
        status, answer, _ = a.request("POST", f"/dash/gate/license?token={token}", body, cookie=False)
        keys = json.loads(answer).get("keys", [])
        check(status == 200 and kids and len(keys) == len(kids), f"Clear Key license for {len(kids)} keys")
        unpack = lambda s: base64.urlsafe_b64decode(s + "==").hex()
        pairs = {unpack(k["kid"]): unpack(k["k"]) for k in keys}
        # FFmpeg starts with the newest period: it may already have the next key
        coming = json.loads(a.request("GET", f"/api/pull/gate?token={token}", cookie=False)[1])["keys"]["next"]
        pairs[coming["kid"]] = coming["cenc_key"]
        good, text = record("dash.mp4", 4, "-cenc_decryption_keys", ":".join(f"{k}={v}" for k, v in pairs.items()),
                            "-i", f"https://{HOST}:{a.ports['https']}/dash/gate/manifest.mpd?token={token}", env=trust)
        check(good, f"DASH with Common Encryption: {text}")

    def srtp():
        time.sleep(1)
        due = a.cameras()["gate"]["keys"]["next"]["from"] / 1000 - time.time()
        time.sleep(max(0, due + 0.5))  # right after a change
        file = tmp / "srtp.sdp"
        file.write_bytes(a.request("GET", f"/sdp/gate/ff.sdp?token={token}", cookie=False)[1])
        check("RTP/SAVP" in file.read_text() and "a=crypto:1 AES_CM_128_HMAC_SHA1_80" in file.read_text(), "SDP with SRTP keys")
        good, text = record("srtp.mp4", 6, "-fflags", "+genpts", "-protocol_whitelist", "file,udp,rtp,srtp,crypto", "-i", file)
        check(good, f"SRTP: {text}")

    def new_signing_key():
        time.sleep(7)
        a.api("POST", "/api/signing/key", {})

    together(rtsps, rtmps, srt, hls, dash, srtp, new_signing_key)


# ---------------------------------------------------------------- inputs, access, administration
def inputs():
    a, b = Relay("a"), Relay("b")
    udp = udp_block(4)
    a.add("gate", push_input("gate"), FAST)
    a.add("open", push_input("open"), {"encrypt": False, "sign": "off"}, push=[{"id": "plain", "url": f"rtp://127.0.0.1:{udp}"}])
    rtmp_camera(a, "gate")
    rtmp_camera(a, "open")
    a.wait(["gate", "open"])
    token, other = a.token(), a.token("open")
    http = f"http://127.0.0.1:{a.ports['http']}"
    urls = {"rtsp": f"rtsp://127.0.0.1:{a.ports['rtsp']}/live/open?token={token}",
            "rtmp": f"rtmp://127.0.0.1:{a.ports['rtmp']}/live/open?token={token}",
            "srt": f"srt://127.0.0.1:{a.ports['srt']}?mode=caller&streamid=live/open?token={token}",
            "hls": f"{http}/hls/open/index.m3u8?token={token}",
            "dash": f"{http}/dash/open/manifest.mpd?token={token}"}
    for p, url in urls.items():
        b.add("p-" + p, {"type": "pull", "url": url}, {"encrypt": False})
    b.add("p-rtp", {"type": "rtp", "sdp": a.request("GET", f"/sdp/open/plain.sdp?token={token}")[1].decode()}, {"encrypt": False})
    b.wait(["p-" + p for p in PROTOCOLS])
    mark = max(e["id"] for e in b.api("GET", "/api/status")["events"])

    def stay():
        time.sleep(14)
        # HLS and DASH come in pieces: one look can fall into a pause of a busy computer, some cannot.
        until(lambda: all(c["fps"] > 20 for c in b.cameras().values()), 5)
        status = b.api("GET", "/api/status")
        problems = [f"{e['camera']}: {e['text']}" for e in status["events"] if e["id"] > mark and e["level"] != "info"]
        for c in status["cameras"]:
            check(c["state"] == "live" and c["fps"] > 20 and (c["signing"] or {}).get("signatures", 0) > 5 and not [p for p in problems if p.startswith(c["id"] + ":")],
                  f"'{c['id']}' {c['state']}, {c.get('fps')} fps, {(c['signing'] or {}).get('signatures')} signatures {problems}")

    def play(url, *args):
        return ffmpeg(*args, "-i", url, "-t", 1, "-f", "null", "-")

    def refusals():
        tls = ["-rtsp_transport", "tcp", "-ca_file", a.rootfile]
        secure = f"rtsps://{HOST}:{a.ports['rtsps']}/live/gate?token="
        srt = f"srt://127.0.0.1:{a.ports['srt']}?mode=caller&connect_timeout=3000&streamid=live/gate?token={token}"
        rtmp = f"rtmp://127.0.0.1:{a.ports['rtmp']}/live/"
        tests = {"RTSPS with a token works": (play(secure + token, *tls), False),
                 "RTSP without encryption is refused": (play(f"rtsp://127.0.0.1:{a.ports['rtsp']}/live/gate?token={token}", "-rtsp_transport", "tcp"), True),
                 "RTMP without encryption is refused": (play(rtmp + "gate?token=" + token), True),
                 "a token for another camera is refused": (play(secure + other, *tls), True),
                 "SRT without a passphrase is refused": (play(srt), True),
                 "SRT with a wrong passphrase is refused": (play(srt + "&passphrase=0123456789abcdef"), True),
                 "a camera with a wrong publish key is refused": (ffmpeg("-re", "-f", "lavfi", "-i", "testsrc2=s=320x240", "-t", 2, "-c:v", "libx264", "-f", "flv", rtmp + "gate?key=wrong"), True)}
        for text, (p, refused) in tests.items():
            check(fails(p) == refused, text)

    def refused_udp():
        """RTSPS must not send media outside of the encrypted connection."""
        with a.tls.wrap_socket(socket.create_connection((HOST, a.ports["rtsps"])), server_hostname=HOST) as s:
            s.settimeout(10)
            url = f"rtsps://{HOST}/live/gate"
            s.sendall(f"DESCRIBE {url}?token={token} RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode())
            first = s.recv(20)
            s.recv(65536)
            s.sendall(f"SETUP {url}/streamid=0 RTSP/1.0\r\nCSeq: 2\r\nTransport: RTP/AVP;unicast;client_port=40000-40001\r\n\r\n".encode())
            check(b"200" in first and b"461" in s.recv(65536), "RTSPS with media over plain UDP is refused")

    def web():
        playlist = a.request("GET", f"/hls/gate/index.m3u8?token={token}", cookie=False)[1].decode()
        key = "/hls/gate/" + playlist.split('URI="')[1].split("?")[0]
        for path, text in ((key, "HLS key"), (key + "?token=" + other, "HLS key of another camera"), ("/hls/gate/index.m3u8", "playlist"), ("/dash/gate/manifest.mpd", "manifest"),
                           ("/api/pull/gate", "key service"), ("/sdp/open/plain.sdp", "SDP"), ("/api/status", "status"), ("/api/cameras/gate", "configuration"), ("/api/tokens", "tokens")):
            check(a.request("GET", path, cookie=False)[0] in (401, 403), f"{text} without permission is refused")
        check(len(a.request("GET", f"{key}?token={token}", cookie=False)[1]) == 16, "HLS key with a token")
        for path in ("/../settings.json", "/..%2fsettings.json", "/vendor/..%2f..%2fREADME.md", "/%2e%2e/README.md"):
            check(a.request("GET", path)[0] in (400, 404), f"no file outside of the web folder: {path}")
        request = urllib.request.Request(f"https://{HOST}:{a.ports['https']}/api/cameras/gate/keys", b'{"revoke":true}', {"Cookie": a.cookie, "Content-Type": "text/plain"})
        try:
            code = urllib.request.urlopen(request, context=a.tls, timeout=10).status
        except urllib.error.HTTPError as e:
            code = e.code
        check(code == 400, "a form of a foreign page cannot change anything")

    together(stay, refusals, refused_udp, web)

    # ---- revoking, files, restart

    viewer = ffmpeg("-rtsp_transport", "tcp", "-ca_file", a.rootfile, "-i", f"rtsps://{HOST}:{a.ports['rtsps']}/live/gate?token={token}", "-t", 60, "-c", "copy", "-f", "null", "-")
    end = time.time() + 10
    watching = lambda: [v for v in a.api("GET", "/api/status")["viewers"] if v["camera"] == "gate" and v["protocol"] == "rtsps"]
    while time.time() < end and not any(v["bytes"] > 300000 for v in watching()):
        time.sleep(0.3)
    seen = watching()
    check(bool(seen) and "TLS" in seen[0]["cipher"], f"the viewer is listed: {seen}")
    a.api("POST", "/api/cameras/gate/keys", {"revoke": True})
    time.sleep(0.5)
    check(not {v["id"] for v in seen} & {v["id"] for v in watching()}, "revoking the key disconnects viewers")
    text = (a.dir / "settings.json").read_text() + (a.dir / "identity.json").read_text() + "".join(p.read_text() for p in (a.dir / "keys").iterdir())
    check(token not in text and "gatekey" not in text and "PRIVATE KEY" not in text, "no secrets in the files of the relay")
    logs = "".join((tmp / f"{n}.log").read_text(errors="replace") for n in "ab")
    check(token not in logs and "gatekey" not in logs, "no secrets in the logs")
    before = a.api("GET", "/api/status")
    a.process.terminate()
    code = a.process.wait(timeout=20)
    check(code == 0 or os.name == "nt", f"the relay stops cleanly ({code})")
    a.start()
    after = a.api("GET", "/api/status")
    check(after["identity"]["signing"]["serial"] == before["identity"]["signing"]["serial"] and len(after["cameras"]) == 2, "keys and cameras survive a restart")


# ---------------------------------------------------------------- all kinds of cameras
def cameras():
    a, b = Relay("a"), Relay("b")
    plain = {"encrypt": False, "sign": "off", "require_token": False}
    for id, video in {"h264": "h264", "h265": "h265", "av1": "av1"}.items():
        a.add(id, push_input(id), plain)
        rtmp_camera(a, id, video)
    udp = udp_block(20)
    out = lambda video, audio, *options: lambda: ffmpeg(*picture(video, audio), *options, "-")
    web = simulated.http_camera({"mjpeg": ("multipart/x-mixed-replace; boundary=ffmpeg", out("mjpeg", "", "-f", "mpjpeg")),
                                 "ts": ("video/mp2t", out("h265", "aac", "-f", "mpegts")), "flv": ("video/x-flv", out("h264", "aac", "-f", "flv"))})

    def dash(name, video, *options, segment=1):
        ffmpeg(*picture(video), "-f", "dash", "-method", "PUT", "-seg_duration", segment, *options, f"http://127.0.0.1:{web}/{name}/live.mpd")
    dash("timeline", "h264", "-streaming", 0, "-use_timeline", 1)
    dash("numbers", "h265", "-streaming", 0, "-use_timeline", 0)
    dash("window", "h264", "-use_timeline", 1, "-window_size", 5, "-extra_window_size", 10, segment=2)
    dash("list", "h264", "-streaming", 0, "-use_timeline", 0, "-use_template", 0)
    ffmpeg(*picture("h265"), "-f", "hls", "-method", "PUT", "-hls_time", 1, "-hls_segment_type", "fmp4", "-hls_flags", "delete_segments", f"http://127.0.0.1:{web}/hls/live.m3u8")
    camera(f"udp://127.0.0.1:{udp}?pkt_size=1316", "h265", "aac", "-f", "mpegts")
    camera(f"udp://239.77.1.1:{udp + 2}?pkt_size=1316&localaddr=127.0.0.1&ttl=0", "h264", "aac", "-f", "mpegts")
    camera(f"rtp://127.0.0.1:{udp + 4}", "mpeg4", "aac", "-f", "rtp_mpegts")
    camera(f"rtp://127.0.0.1:{udp + 6}", "mjpeg", "", "-f", "rtp")
    camera(f"srt://127.0.0.1:{udp + 8}?mode=listener&passphrase=0123456789abc&pbkeylen=32", "h265", "aac", "-f", "mpegts")
    group, port = "239.77.1.2", udp + 12
    described = f"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=Camera\r\nc=IN IP4 {group}/1\r\nt=0 0\r\nm=video {port} RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1\r\na=control:video\r\n"
    # Lifetime 0: the packets do not leave this computer.
    multicast = simulated.rtsp_multicast(described, group, port, lambda: camera(f"rtp://{group}:{port}?ttl=0", "h264", "", "-f", "rtp"))
    a.wait(["h264", "h265", "av1"])

    rtsp = f"127.0.0.1:{a.ports['rtsp']}/live"
    login = f"{simulated.USER}:{simulated.PASSWORD.replace(':', '%3A')}@127.0.0.1"
    digest = {n: simulated.rtsp_with_digest(n, a.ports["rtsp"]) for n in ("MD5", "SHA-256")}
    urls = {
        "rtsp-udp": (f"rtsp://{rtsp}/h264", "udp"),
        "rtsp-http": (f"rtsp://127.0.0.1:{simulated.rtsp_over_http(a.ports['rtsp'])}/live/h265", "http"),
        "rtsp-multicast": (f"rtsp://127.0.0.1:{multicast}/stream", "multicast"),
        "rtsp-md5": (f"rtsp://{login}:{digest['MD5']}/live/h264", "tcp"),
        "rtsp-sha256": (f"rtsp://{login}:{digest['SHA-256']}/live/h265", "tcp"),
        "rtmp-h265": (f"rtmp://127.0.0.1:{a.ports['rtmp']}/live/h265", "tcp"),
        "http-mjpeg": (f"http://127.0.0.1:{web}/live/mjpeg", "tcp"),
        "http-mjpeg-md5": (f"http://{login}:{web}/live/mjpeg/md5", "tcp"),
        "http-mjpeg-sha256": (f"http://{login}:{web}/live/mjpeg/sha256", "tcp"),
        "http-ts": (f"http://127.0.0.1:{web}/live/ts", "tcp"),
        "http-flv": (f"http://127.0.0.1:{web}/live/flv", "tcp"),
        "hls": (f"http://127.0.0.1:{web}/hls/live.m3u8", "tcp"),
        "dash-timeline": (f"http://127.0.0.1:{web}/timeline/live.mpd", "tcp"),
        "dash-numbers": (f"http://127.0.0.1:{web}/numbers/live.mpd", "tcp"),
        "dash-window": (f"http://127.0.0.1:{web}/window/live.mpd", "tcp"),
        "dash-list": (f"http://127.0.0.1:{web}/list/live.mpd", "tcp"),
        "dash-digest": (f"http://{login}:{web}/secret/md5/timeline/live.mpd", "tcp"),
        "dash-basic": (f"http://{login}:{web}/secret/basic/numbers/live.mpd", "tcp"),
        "udp": (f"udp://127.0.0.1:{udp}", "tcp"),
        "udp-multicast": (f"udp://239.77.1.1:{udp + 2}?localaddr=127.0.0.1", "tcp"),
        "rtp-mpegts": (f"rtp://127.0.0.1:{udp + 4}", "tcp"),
        "srt-calls": (f"srt://127.0.0.1:{udp + 8}?mode=caller&passphrase=0123456789abc", "tcp"),
        "srt-listens": (f"srt://127.0.0.1:{udp + 10}?mode=listener", "tcp"),
    }
    for id, (url, transport) in urls.items():
        b.add(id, {"type": "pull", "url": url, "transport": transport}, {"encrypt": False})
    b.add("rtp", {"type": "rtp", "sdp": f"v=0\no=- 0 0 IN IP4 127.0.0.1\ns=x\nc=IN IP4 127.0.0.1\nt=0 0\nm=video {udp + 6} RTP/AVP 26\n"}, {"encrypt": False})
    time.sleep(0.5)
    camera(f"srt://127.0.0.1:{udp + 10}?mode=caller", "h264", "aac", "-f", "mpegts")

    # ---- ONVIF, while the others start
    old = simulated.OnvifCamera("Old", f"rtsp://192.0.2.7:{digest['MD5']}/live/h264?a=1&amp;b=2", False, clock_offset=-7200)
    new = simulated.OnvifCamera("New", f"rtsp://192.0.2.7:{digest['SHA-256']}/live/h265", True)
    found = b.api("POST", "/api/onvif/find", {})
    # The test of the interface may have one more at the same time.
    check({f["url"]: (f["name"], f["location"]) for f in found}.items() >= {c.url: (c.name + " Cam", "Yard") for c in (old, new)}.items(), f"ONVIF cameras found: {[f['name'] for f in found]}")
    ask = lambda c, password: b.request("POST", "/api/onvif/streams", {"device": c.url, "user": simulated.USER, "password": password})
    status, answer, _ = ask(old, "wrong")
    check(status == 400 and "password" in answer.decode(), f"wrong ONVIF password: {answer.decode()}")
    for c, codec, count in ((old, "H.264", 2), (new, "H.265", 1)):
        status, answer, _ = ask(c, simulated.PASSWORD)
        j = json.loads(answer)
        ok = status == 200 and len(j["profiles"]) == count and j["profiles"][0]["codec"] == codec and j["device"]["model"] == c.name
        if check(ok, f"ONVIF streams of '{c.name}': {[(p['name'], p['codec'], p['width'], p['height'], p['fps']) for p in j.get('profiles', [])]} {j.get('error', '')}"):
            urls["onvif-" + c.name.lower()] = None
            b.add("onvif-" + c.name.lower(), {"type": "pull", "url": j["profiles"][0]["url"]}, {"encrypt": False})
    status, answer, _ = b.request("POST", "/api/onvif/streams", {"device": f"127.0.0.1:{tcp_ports(1)[0]}"})
    check(status == 400 and "does not answer" in answer.decode(), f"no camera there: {answer.decode()}")
    b.wait([*urls, "rtp"], 20)
    time.sleep(3)  # sources that have kept some seconds for us send them at once
    mark = max(e["id"] for e in b.api("GET", "/api/status")["events"])
    seen = {}
    for _ in range(6):
        time.sleep(1.5)
        for id, c in b.cameras().items():
            seen.setdefault(id, []).append(c["fps"])
    # Some bring pictures that they have kept at first. Then: no gaps, and not faster than the camera.
    # Single values waver, because HLS and DASH come in pieces of a second.
    uneven = {id: rates for id, rates in seen.items() if not (21 < sum(rates[-4:]) / 4 < 29 and all(14 < r < 40 for r in rates[-4:]))}
    status = b.api("GET", "/api/status")
    problems = [f"{e['camera']}: {e['text']}" for e in status["events"] if e["id"] > mark and e["level"] != "info"]
    for c in status["cameras"]:
        mine = [p for p in problems if p.startswith(c["id"] + ":")]
        check(c["state"] == "live" and not mine and c["id"] not in uneven and c["signing"]["signatures"] > 5,
              f"'{c['id']}' {c['state']} {[t['codec'] for t in c['tracks']]}{' converted' if c['converted'] else ''}, {c['fps']} fps, {c['signing']['signatures']} signatures {uneven.get(c['id'], '')} {mine}")


# ---------------------------------------------------------------- WebRTC
def webrtc():
    a = Relay("a")
    b = Relay("b", roots=a.root)
    a.add("whip", push_input("whip"), {"encrypt": True, "rotate_seconds": 0})  # FFmpeg sends with WHIP
    a.add("hall", push_input("hall"), {"encrypt": True, "rotate_seconds": 0})
    a.add("door", push_input("door"), {"encrypt": True, "rotate_seconds": 0})
    a.add("bframes", push_input("bframes"), {"encrypt": True})
    b.add("pushed", push_input("pushed"), {"encrypt": False, "sign": "keep"})
    a.add("gate", push_input("gate"), {"encrypt": True, "rotate_seconds": 0},
          push=[{"id": "tob", "url": f"whips://:pushedkey@{HOST}:{b.ports['https']}/whip/pushed", "verify_tls": False}])
    ffmpeg(*picture("h264", "opus"), "-authorization", "whipkey", "-f", "whip", f"http://127.0.0.1:{a.ports['http']}/whip/whip")
    rtmp_camera(a, "gate", "h264")
    rtsp_camera(a, "door", "h264")
    rtmp_camera(a, "hall", "h265")
    rtmp_camera(a, "bframes", "h264b")
    a.wait(["whip", "gate", "door", "hall", "bframes"])
    token = a.token()
    bad = simulated.BadNetwork(a.ports["http"], loss=0.03, delay=0.02, jitter=0.008)
    urls = {"whip": f"wheps://:{token}@{HOST}:{a.ports['https']}/whep/whip", "gate": f"wheps://{HOST}:{a.ports['https']}/whep/gate?token={token}",
            "door": f"whep://:{token}@127.0.0.1:{a.ports['http']}/whep/door", "hall": f"wheps://:{token}@{HOST}:{a.ports['https']}/whep/hall",
            "bad": f"whep://:{token}@127.0.0.1:{bad.port}/whep/gate"}
    strict = {"encrypt": False, "sign": "keep", "verify": "require"}
    for id, url in urls.items():
        b.add("w-" + id, {"type": "pull", "url": url}, strict)
    everything = ["pushed", *("w-" + i for i in urls)]
    b.wait(everything)
    time.sleep(2)
    mark = max(e["id"] for e in b.api("GET", "/api/status")["events"])
    before = {c: b.cameras()[c]["source_signature"] for c in everything}
    recorded = {}

    def record(id):  # what comes out of relay B again: is it complete?
        file = tmp / f"{id}.mkv"
        p = ffmpeg("-rtsp_transport", "tcp", "-i", f"rtsp://127.0.0.1:{b.ports['rtsp']}/live/{id}?token={other}", "-t", 8, "-c", "copy", file)
        p.wait(timeout=25)
        decoded = subprocess.run([FFMPEG, "-v", "error", "-i", str(file), "-map", "0:a", "-af", "volumedetect", "-f", "null", "-", "-map", "0:v", "-fps_mode", "passthrough", "-f", "framemd5", "-"], env=ENV, capture_output=True, text=True)
        times = [int(l.split(",")[2]) for l in decoded.stdout.splitlines() if l and l[0] == "0"]
        gaps = [y - x for x, y in zip(times, times[1:])]
        damage = [l for l in decoded.stderr.splitlines() if "volumedetect" not in l]
        level = subprocess.run([FFMPEG, "-v", "info", "-i", str(file), "-map", "0:a", "-af", "bandpass=f=440:w=60,volumedetect", "-f", "null", "-"], env=ENV, capture_output=True, text=True).stderr
        volume = float(level.split("mean_volume: ")[1].split()[0]) if "mean_volume: " in level else -99
        recorded[id] = len(times)
        check(len(times) > 180 and max(gaps) < 90 and not damage, f"recording of '{id}': {len(times)} pictures, longest gap {max(gaps, default=0)} ms, damage: {damage[:2]}")
        check(-30 < volume < -15, f"the tone of '{id}' is there: {volume} dB")  # 440 Hz sine of FFmpeg: -21 dB
    other = b.token()

    def refused():
        def post(path, sdp, secret="", kind="application/sdp"):
            request = urllib.request.Request(f"https://{HOST}:{a.ports['https']}{path}", sdp.encode(), {"Content-Type": kind, "Authorization": "Bearer " + secret}, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=10, context=a.tls) as r:
                    return r.status, r.read().decode(), r.headers
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode(), e.headers
        offer = simulated.browser_offer()
        for path, sdp, secret, expected, text in (("/whep/gate", offer, "wrong", 403, "token"), ("/whep/none", offer, token, 404, "unknown"), ("/whep/gate", "hello", token, 400, "session"),
                                                  ("/whep/gate", offer.replace("H264", "VP8"), token, 406, "cannot play"), ("/whep/hall", offer, token, 406, "H.265"),
                                                  ("/whep/bframes", offer, token, 406, "B-frames"), ("/whip/whip", offer.replace("recvonly", "sendonly"), "wrong", 403, "key")):
            status, answer, _ = post(path, sdp, secret)
            check(status == expected and text in answer, f"{path} {expected}: {answer.strip()[:120]}")
        check(post("/whep/gate", offer, token, "text/plain")[0] == 415, "only session descriptions")
        status, answer, headers = post("/whep/gate", offer, token)
        check(status == 201 and "a=ice-lite" in answer and "a=setup:active" in answer and f" {a.ports['webrtc']} typ host" in answer and "profile-level-id=42e01f" in answer, "offer of a browser accepted")
        session = headers["Location"]
        check(a.request("PATCH", session, cookie=False)[0] == 204 and a.request("DELETE", session, cookie=False)[0] == 200, "session changed and ended")
        time.sleep(0.2)
        check(a.request("DELETE", session, cookie=False)[0] == 404, "session is gone")

    together(*[lambda id=id: record(id) for id in everything], refused)
    status = b.api("GET", "/api/status")
    problems = [f"{e['camera']}: {e['text']}" for e in status["events"] if e["id"] > mark and e["level"] != "info"]
    for c in status["cameras"]:
        sig, old = c["source_signature"], before[c["id"]]
        check(c["state"] == "live" and 20 < c["fps"] < 30 and sig["state"] == "valid" and sig["valid"] > old["valid"] + 5 and sig["invalid"] == old["invalid"] and not [p for p in problems if p.startswith(c["id"] + ":")],
              f"'{c['id']}' {c['state']} {[t['codec'] for t in c['tracks']]}, {c['fps']} fps, {sig['valid']} signatures valid, {sig['invalid']} changed, {sig['incomplete']} incomplete {problems}")
    watching = {v["remote"]: v for v in a.api("GET", "/api/status")["viewers"] if v["protocol"] == "webrtc"}
    check(len(watching) == 5 and all("SRTP" in v["cipher"] and v["bytes"] > 100000 for v in watching.values()), f"five receivers: {[(v['camera'], v['rtt_ms'], v['lost'], v['sent_again']) for v in watching.values()]}")
    worst = max(watching.values(), key=lambda v: v["sent_again"])
    check(bad.dropped > 20 and worst["sent_again"] > 10 and 30 < worst["rtt_ms"] < 90, f"bad network: {bad.dropped} of {bad.passed + bad.dropped} packets dropped, {worst['sent_again']} sent again, round trip {worst['rtt_ms']} ms")

    # ---- keys: a connection survives one change, not two, and a revoked key ends it at once
    mine = lambda: {v["id"] for v in a.api("GET", "/api/status")["viewers"] if v["protocol"] == "webrtc" and v["camera"] == "door"}
    first = mine()
    a.api("POST", "/api/cameras/door/keys", {})
    time.sleep(1)
    check(mine() == first and len(first) == 1, "the connection goes on after a key change")
    a.api("POST", "/api/cameras/door/keys", {})
    time.sleep(0.5)
    check(not mine() & first, "after the second one its keys are too old")

    def back(why):
        end = time.time() + 12
        while time.time() < end and not (mine() and b.cameras()["w-door"]["state"] == "live"):
            time.sleep(0.2)
        check(bool(mine()) and b.cameras()["w-door"]["state"] == "live", f"connected again {why}")
    back("with new keys")
    second = mine()
    a.api("POST", "/api/cameras/door/keys", {"revoke": True})
    time.sleep(0.5)
    check(not mine() & second, "revoking the key disconnects WebRTC receivers")
    back("after the key was revoked")
    logs = "".join((tmp / f"{n}.log").read_text(errors="replace") for n in "ab")
    check(token not in logs and "whipkey" not in logs and "pushedkey" not in logs, "no secrets in the logs")
    for r in (a, b):  # with connections in both directions
        r.process.terminate()
        code = r.process.wait(timeout=20)
        check(code == 0 or os.name == "nt", f"relay {r.name} stops cleanly ({code})")


# ---------------------------------------------------------------- control
def control():
    a = Relay("a")
    b = Relay("b", roots=a.root)
    c = Relay("c", roots=b.root)
    a.add("feed", push_input("feed"), {"encrypt": False, "sign": "off", "require_token": False})
    rtsp_camera(a, "feed", "h264")
    a.wait(["feed"])
    speaker = simulated.TalkingCamera(a.ports["rtsp"])
    login = f"{simulated.USER}:{simulated.PASSWORD.replace(':', '%3A')}@127.0.0.1"
    device = simulated.OnvifCamera("Dome", "", True, clock_offset=3600)
    stream = f"rtsp://{login}:{speaker.port}/live/feed"
    b.add("dome", {"type": "pull", "url": stream}, {"encrypt": True}, control={"url": f"127.0.0.1:{device.port}", "profile": "low"})  # with the login of the stream
    b.add("fixed", {"type": "pull", "url": f"rtsp://127.0.0.1:{a.ports['rtsp']}/live/feed"}, {"encrypt": True})
    see, move = b.token(name="Viewer"), b.token(name="Guard", control=True)
    c.add("far", {"type": "relay", "url": f"https://{HOST}:{b.ports['https']}", "camera": "dome", "token": move, "protocol": "srt"}, {"encrypt": True})
    c.add("seen", {"type": "relay", "url": f"https://{HOST}:{b.ports['https']}", "camera": "dome", "token": see, "protocol": "srt"}, {"encrypt": True})
    b.wait(["dome", "fixed"])
    c.wait(["far", "seen"])

    def ready(relay, camera, token, seconds=10):
        end = time.time() + seconds
        while time.time() < end:
            _, j = relay.ask("GET", f"/control/{camera}", token=token)
            if j["control"]["ptz"] and j["control"]["events"] and j["control"]["talk"]:
                break
            time.sleep(0.2)
        return j
    j = ready(b, "dome", move)
    check(j["allowed"] and j["control"]["ptz"] and [p["name"] for p in j["control"]["ptz"]["presets"]] == ["Gate", "Car park"] and j["control"]["talk"] and j["control"]["events"], f"the camera can be controlled: {j}")
    j = b.ask("GET", "/control/fixed", token=move)[1]["control"]
    check(j["state"] == "ready" and not j["ptz"] and not j["talk"] and not j["events"], f"another one cannot: {j}")
    guard, viewer = c.token(control=True), c.token()
    check(ready(c, "far", guard)["control"]["ptz"]["pan_tilt"], "and through another relay")

    # ---- who may
    for path, body, kind in (("/control/dome", {"action": "home"}, "application/json"), ("/control/dome/talk", {}, "application/json"), ("/speak/dome", b"v=0", "application/sdp")):
        for token, text in ((see, "does not allow"), ("wrong", "invalid"), ("", "invalid")):
            status, j = b.ask("POST", path, body, token, kind)
            check(status == 403 and text in j["error"], f"{path} is refused with {'a token for viewing' if token == see else 'no valid token'}: {j.get('error')}")
    check(b.ask("GET", "/control/dome", token="wrong")[0] == 403 and b.ask("GET", "/control/dome", token=see)[1]["allowed"] is False, "a token for viewing shows the state only")
    check(not device.moves and not speaker.speaking, "nothing has reached the camera")

    # ---- moving
    def go(relay, camera, token, **command):
        return relay.ask("POST", f"/control/{camera}", command, token)
    check(go(b, "dome", move, action="move", x=0.5, y=-2, zoom=0)[0] == 200 and device.moves[-1][1:] == ("ContinuousMove", [0.5, -1.0, 0.0]), f"move: {device.moves[-1:]}")
    time.sleep(1.5)
    go(b, "dome", move, action="move", x=0.5, y=0, zoom=0.25)
    renewed = time.monotonic()
    time.sleep(3)
    check(device.moves[-1][1] == "Stop" and 2 < device.moves[-1][0] - renewed < 3 and len(device.moves) == 3, f"the camera stops when nobody goes on: {[m[1] for m in device.moves]}")
    go(b, "dome", move, action="move", x=-1, y=0, zoom=0)
    go(b, "dome", move, action="stop")
    check([m[1] for m in device.moves[-2:]] == ["ContinuousMove", "Stop"], "stop")
    for command, expected in (({"action": "goto", "preset": "2"}, ("GotoPreset", "2")), ({"action": "home"}, ("GotoHomePosition", "")), ({"action": "save", "name": "Door & <yard>"}, ("SetPreset", "Door &amp; &lt;yard&gt;")), ({"action": "delete", "preset": "1"}, ("RemovePreset", "1"))):
        status, j = go(b, "dome", move, **command)
        check(status == 200 and device.moves[-1][1:] == expected, f"{command}: {j}")
    names = [p["name"] for p in b.ask("GET", "/control/dome", token=move)[1]["control"]["ptz"]["presets"]]
    check(names == ["Car park", "Door & <yard>"], f"positions afterwards: {names}")
    for command, text in (({"action": "goto", "preset": "99"}, "does not exist"), ({"action": "goto"}, "Choose"), ({"action": "jump"}, "Unknown"), ({"action": "save"}, "name")):
        status, j = go(b, "dome", move, **command)
        check(status == 400 and text in j["error"], f"{command} is refused: {j.get('error')}")
    check(go(b, "fixed", move, action="move", x=1)[0] == 400, "a camera without ONVIF cannot be moved")

    # ---- events
    last = b.ask("GET", "/control/dome", token=see)[1]["control"]["last_event"]
    answers = {}

    def wait_for(relay, camera, token, after, key):
        start = time.monotonic()
        answers[key] = relay.ask("GET", f"/control/{camera}?after={after}&wait=10", token=token)[1], time.monotonic() - start
    waiting = [threading.Thread(target=wait_for, args=x) for x in ((b, "dome", see, last, "b"), (c, "seen", viewer, 0, "c"))]
    for t in waiting:
        t.start()
    time.sleep(1)
    device.report("Monitoring/ProcessorUsage", {"Value": "17"})
    device.report("RuleEngine/CellMotionDetector/Motion", {"IsMotion": "false"}, operation="Initialized")
    device.report("RuleEngine/CellMotionDetector/Motion", {"IsMotion": "true"})
    device.report("RuleEngine/CellMotionDetector/Motion", {"IsMotion": "true"})
    for t in waiting:
        t.join()
    for key, (j, seconds) in answers.items():
        check(len(j["events"]) == 1 and j["events"][0]["kind"] == "motion" and j["events"][0]["active"] and [x["text"] for x in j["control"]["active"]] == ["Motion"] and seconds < 4, f"relay {key} reports motion after {seconds:.1f} s: {j['events']}")
    device.report("Device/Trigger/DigitalInput", {"LogicalState": "true"}, {"InputToken": "Door 1"})
    device.report("RuleEngine/LineDetector/Crossed", {"ObjectId": "15"}, {"Rule": "Fence"})
    device.report("RuleEngine/CellMotionDetector/Motion", {"IsMotion": "false"})
    time.sleep(1)
    j = b.ask("GET", f"/control/dome?after={last + 1}", token=see)[1]
    check([(e["text"], e.get("active")) for e in j["events"]] == [("Digital input (Door 1)", True), ("Line crossed (Fence)", None), ("Motion", False)] and [x["text"] for x in j["control"]["active"]] == ["Digital input (Door 1)"], f"more events: {j}")
    before = device.subscription
    with device.news:
        device.subscription += 5  # the camera has forgotten us
    time.sleep(0.1)
    check(device.renewals >= 0 and device.pulls > 1, f"{device.pulls} requests for events")

    # ---- speaking
    def speak(relay, camera, token, seconds):
        status, j = relay.ask("POST", f"/control/{camera}/talk", {}, token)
        if not check(status == 201, f"speaking through '{camera}' begins: {j}"):
            return ""
        session, start, sent = j["session"], time.monotonic(), 0
        while sent < seconds * 8000:
            piece = simulated.alaw_tone(0.1, at=sent)
            status, j = relay.ask("POST", f"/control/{camera}/talk/{session}", piece, token, "audio/PCMA")
            if status != 200:
                check(False, f"sound refused: {j}")
                break
            sent += len(piece)
            time.sleep(max(0, start + sent / 8000 - time.monotonic()))
        return session

    def heard(what, seconds, less=0.2):
        time.sleep(0.6)
        length, share, pause = speaker.tone()
        check(seconds - less < length < seconds + 0.1 and share > 0.9 and pause < 0.2, f"{what}: the camera hears {length:.2f} s, {share * 100:.0f} % of it the tone, longest pause {pause * 1000:.0f} ms")
        speaker.heard, speaker.times = b"", []
    session = speak(b, "dome", move, 3)
    status, j = b.ask("POST", "/control/dome/talk", {}, move)
    check(status == 409 and "Guard is speaking" in j["error"], f"only one at a time: {j.get('error')}")
    check(b.ask("GET", "/control/dome", token=see)[1]["speaker"]["who"] == "Guard", "the state says who speaks")
    b.ask("DELETE", f"/control/dome/talk/{session}", token=move)
    heard("in pieces over HTTPS", 3)
    check(speaker.ended == 1 and b.ask("POST", f"/control/dome/talk/{session}", b"\x55" * 800, move, "audio/PCMA")[0] == 410, "the conversation has ended")

    session = speak(c, "far", guard, 2)
    c.ask("DELETE", f"/control/far/talk/{session}", token=guard)
    heard("through two relays", 2)
    status, j = c.ask("POST", "/control/seen/talk", {}, guard)
    check(status == 409 and "does not allow control" in j["error"], f"a token for viewing at the other relay does not allow it: {j.get('error')}")

    p = ffmpeg("-re", "-f", "lavfi", "-i", "sine=440:r=48000:d=4", "-c:a", "opus", "-strict", "-2", "-ac", "2", "-authorization", move, "-f", "whip", f"http://127.0.0.1:{b.ports['http']}/speak/dome")
    p.wait(timeout=20)
    heard("over WebRTC", 4, 0.6)  # FFmpeg does not wait at the end
    speak(b, "dome", move, 0.3)
    ended = speaker.ended
    time.sleep(5.8)
    check(speaker.ended == ended + 1 and b.ask("GET", "/control/dome", token=see)[1]["speaker"] is None, "without sound it ends by itself")

    # ---- through another relay, and after the camera has forgotten the subscription
    check(go(c, "far", guard, action="move", x=1, y=0, zoom=0)[0] == 200 and go(c, "far", guard, action="stop")[0] == 200 and [m[1] for m in device.moves[-2:]] == ["ContinuousMove", "Stop"], "moved through two relays")
    status, j = go(c, "seen", guard, action="home")
    check(status == 400 and "does not allow control" in j["error"], f"not with a token for viewing: {j.get('error')}")
    end = time.time() + 25
    while time.time() < end and device.subscription < before + 6:
        time.sleep(0.2)
    check(device.subscription >= before + 6, "a new subscription after the camera has lost the old one")
    last = b.ask("GET", "/control/dome", token=see)[1]["control"]["last_event"]
    device.report("VideoSource/GlobalSceneChange/ImagingService", {"State": "true"})
    j = b.ask("GET", f"/control/dome?after={last}&wait=8", token=see)[1]
    check([e["kind"] for e in j["events"]] == ["tamper"], f"events arrive again: {j['events']}")
    files = "".join((r.dir / "settings.json").read_text() for r in (a, b, c)) + "".join((tmp / f"{n}.log").read_text(errors="replace") for n in "abc")
    check(simulated.PASSWORD not in files and move not in files and "%3Acret" not in files, "no passwords in files and logs")
    for r in (c, b):
        r.process.terminate()
        code = r.process.wait(timeout=20)
        check(code == 0 or os.name == "nt", f"relay {r.name} stops cleanly ({code})")


# ---------------------------------------------------------------- video management systems
def vms():
    import re
    a = Relay("a")
    b = Relay("b", roots=a.root, discovery=True)
    c = Relay("c", roots=b.root)
    a.add("feed", push_input("feed"), {"encrypt": False, "sign": "off", "require_token": False})
    rtsp_camera(a, "feed", "h264")
    a.wait(["feed"])
    speaker = simulated.TalkingCamera(a.ports["rtsp"])
    login = f"{simulated.USER}:{simulated.PASSWORD.replace(':', '%3A')}@127.0.0.1"
    device = simulated.OnvifCamera("Dome", "", True)
    b.add("dome", {"type": "pull", "url": f"rtsp://{login}:{speaker.port}/live/feed"}, {"encrypt": True}, control={"url": f"127.0.0.1:{device.port}", "profile": "low"})
    b.add("hall", push_input("hall"), {"encrypt": False})
    b.add("dock", push_input("dock"), {"encrypt": True})
    b.api("PUT", "/api/cameras/hall", dict(b.api("GET", "/api/cameras/hall"), name="Hall & <Stairs>"))
    hall = rtsp_camera(b, "hall", "h264")
    rtsp_camera(b, "dock", "h265")
    b.wait(["dome", "hall", "dock"])
    tokens = {"guard": b.token(name="Guard", control=True), "viewer": b.token(name="Viewer"), "one": b.token("hall", name="One")}
    port = b.ports["onvif"]
    guard, viewer, one = (simulated.OnvifClient(port, t) for t in tokens.values())
    names = lambda answer: re.findall(r'Profiles token="(\w+)"', answer)
    value = lambda answer, name: (re.search(rf"<[\w]+:{name}(?: [^>]*)?>([^<]*)<", answer) or ["", ""])[1]
    end = time.time() + 15
    while time.time() < end and "PTZConfiguration" not in guard.call("media", "GetProfiles")[1]:
        time.sleep(0.2)

    # ---- found by a search
    here = f"http://127.0.0.1:{port}/onvif/device_service"
    found = simulated.search()
    check(here in found and "/name/b" in found[here] and "Profile/Streaming" in found[here], f"a search finds the relay: {found.get(here)}")
    check(f"http://127.0.0.1:{a.ports['onvif']}/onvif/device_service" not in found, "not one that does not want that")
    others = [simulated.search("dn:Printer"), simulated.search(scopes="onvif://www.onvif.org/name/other")]
    check(not any(here in f for f in others) and here in simulated.search(scopes="onvif://www.onvif.org/type"), "only if it is meant")
    check(here not in [x["url"] for x in b.api("POST", "/api/onvif/find", {})] and here in [x["url"] for x in c.api("POST", "/api/onvif/find", {})], "it does not find itself, but another relay finds it")

    # ---- logins
    check(all(guard.call("device", x, login=False)[0] == 200 for x in ("GetSystemDateAndTime", "GetServices", "GetCapabilities", "GetServiceCapabilities")), "time and services without a login")
    for text, client in (("right", viewer), ("4 minutes late", simulated.OnvifClient(port, tokens["viewer"], minutes=-4))):
        check(names(client.call("media", "GetProfiles")[1]) == ["dome", "hall", "dock"], f"login: {text}")
    for text, client in (("wrong", simulated.OnvifClient(port, "x" * 16)), ("empty", simulated.OnvifClient(port, "")), ("from yesterday", simulated.OnvifClient(port, tokens["viewer"], minutes=-1440))):
        status, answer = client.call("media", "GetProfiles")
        check(status == 400 and "ter:NotAuthorized" in answer and "dome" not in answer, f"login refused: {text}")
    status, headers, answer = viewer.send("POST", "/onvif/media_service", viewer.message("media", "GetProfiles", login=False))
    check(status == 401 and headers["WWW-Authenticate"].startswith("Digest") and b"dome" not in answer, "no login: the relay asks for one")
    plain = viewer.message("media", "GetProfiles", login=False)
    check(viewer.digest("POST", "/onvif/media_service", plain)[0] == 200 and viewer.digest("POST", "/onvif/media_service", plain, "wrong")[0] == 401, "login of HTTP")
    used, elsewhere = viewer.message("media", "GetProfiles"), simulated.OnvifClient(port, "", source="127.0.0.2")
    first, again, stolen = viewer.send("POST", "/onvif/media_service", used)[0], viewer.send("POST", "/onvif/media_service", used)[0], elsewhere.send("POST", "/onvif/media_service", used)[0]
    check((first, again, stolen) == (200, 200, 400), f"a recorded login does not work from another computer: {first} {again} {stolen}")
    for text, body in (("no XML", b"hello"), ("no request", b"<a/>"), ("something unknown", viewer.message("device", "FactoryDefault")), ("a large one", b"<a>" + b"x" * 100000 + b"</a>"), ("deep", b"<a>" * 5000)):
        status, _, answer = viewer.send("POST", "/onvif/device_service", body)
        check(status in (400, 500) and b"Fault" in answer, f"answer to {text}: {status}")

    # ---- who sees what
    single = simulated.OnvifClient(port, tokens["guard"], camera="hall")
    check(names(one.call("media", "GetProfiles")[1]) == ["hall"] and names(single.call("media2", "GetProfiles")[1]) == ["hall"], "one camera, because of the token or of the address")
    check(one.call("media", "GetStreamUri", "<ProfileToken>dome</ProfileToken>")[0] == 400 and names(simulated.OnvifClient(port, tokens["one"], camera="dome").call("media", "GetProfiles")[1]) == [], "others stay hidden")
    who = [(value(x.call("device", "GetDeviceInformation")[1], "SerialNumber"), value(x.call("device", "GetNetworkInterfaces")[1], "HwAddress")) for x in (guard, viewer, one, single)]
    check(who[0] == who[1] and len(set(who)) == 3 and all(mac.startswith("02:") for _, mac in who), f"each is a device of its own: {who}")
    for service in ("media", "media2"):
        answer = guard.call(service, "GetProfiles", "<Type>All</Type>" if service == "media2" else "")[1]
        parts = dict(zip(names(answer), re.findall(r"<\w+:Profiles .*?</\w+:Profiles>", answer, re.S)))
        got = {k: (value(p, "Encoding"), value(p, "Width"), value(p, "FrameRateLimit"), "PTZ" in p, "AudioOutput" in p) for k, p in parts.items()}
        check(got["dome"] == ("H264", "640", "25", True, True) and got["hall"] == ("H264", "640", "25", False, False) and got["dock"][0] == ("H265" if service == "media2" else "G711"), f"{service}: {got}")
        check("Hall &amp; &lt;Stairs&gt;" in parts["hall"], f"{service}: the name of the camera")
        check("PTZ" not in viewer.call(service, "GetProfiles", "<Type>All</Type>" if service == "media2" else "")[1], f"{service}: no controls with a token for viewing")
    keep = "<Configuration token='dome'><tt:Encoding>{}</tt:Encoding><tt:Resolution><tt:Width>{}</tt:Width><tt:Height>360</tt:Height></tt:Resolution></Configuration>"
    check([guard.call("media", "SetVideoEncoderConfiguration", keep.format(*x))[0] for x in (("H264", 640), ("H264", 1280), ("JPEG", 640))] == [200, 400, 400], "the video is as it is")

    # ---- the streams
    def uri(camera, protocol="RTSP"):
        old = f"<StreamSetup><tt:Stream>RTP-Unicast</tt:Stream><tt:Transport><tt:Protocol>{protocol}</tt:Protocol></tt:Transport></StreamSetup><ProfileToken>{camera}</ProfileToken>"
        answers = guard.call("media", "GetStreamUri", old)[1], guard.call("media2", "GetStreamUri", f"<Protocol>{'RtspOverHttp' if protocol == 'HTTP' else protocol}</Protocol><ProfileToken>{camera}</ProfileToken>")[1]
        check(value(answers[0], "Uri") == value(answers[1], "Uri"), f"{camera} over {protocol}: {value(answers[0], 'Uri')} {value(answers[1], 'Uri')}")
        return value(answers[0], "Uri")
    check(uri("hall") == f"rtsp://127.0.0.1:{b.ports['rtsp']}/live/hall" and uri("dome") == f"rtsps://127.0.0.1:{b.ports['rtsps']}/live/dome", "addresses")
    check(uri("hall", "HTTP") == f"http://127.0.0.1:{port}/live/hall" and uri("dome", "HTTP") == f"https://127.0.0.1:{b.ports['https']}/live/dome", "addresses through HTTP: an encrypted camera needs HTTPS")

    def play(address, password, *options):
        address = address.replace("://", f"://vms:{password}@").replace("127.0.0.1", HOST if "rtsps" in address or "https" in address else "127.0.0.1")
        return ffmpeg(*options, "-i", address.replace("https://", "rtsp://").replace("http://", "rtsp://"), "-t", 1.5, "-c", "copy", "-f", "null", "-", env=dict(ENV, SSL_CERT_FILE=str(b.rootfile)))
    secure = ["-rtsp_transport", "tcp", "-ca_file", b.rootfile]
    tests = {"RTSP with a digest login": (play(uri("hall"), tokens["viewer"], "-rtsp_transport", "tcp"), False),
             "RTSP over UDP": (play(uri("hall"), tokens["viewer"], "-rtsp_transport", "udp"), False),
             "RTSPS": (play(uri("dome"), tokens["viewer"], *secure), False),
             "RTSP with a wrong password is refused": (play(uri("hall"), "wrong", "-rtsp_transport", "tcp"), True),
             "a camera that the token does not allow is refused": (play(uri("dome"), tokens["one"], *secure), True),
             "RTSP through HTTP": (play(uri("hall", "HTTP"), tokens["viewer"], "-rtsp_transport", "http"), False),
             "RTSP through HTTPS": (play(uri("dome", "HTTP"), tokens["viewer"], "-rtsp_transport", "https"), False),
             "an encrypted camera through HTTP is refused": (play(f"http://127.0.0.1:{port}/live/dome", tokens["viewer"], "-rtsp_transport", "http"), True)}
    for text, (p, refused) in tests.items():
        check(fails(p) == refused, text + ("" if refused or not p.returncode else ": " + p.stderr.read().decode()[-300:]))

    # ---- pictures
    status, answer = guard.call("media", "GetSnapshotUri", "<ProfileToken>hall</ProfileToken>")
    path = re.sub(r"^http://[^/]+", "", value(answer, "Uri"))
    status, headers, jpeg = one.digest("GET", path)
    check(status == 200 and headers["Content-Type"] == "image/jpeg" and jpeg[:2] == b"\xff\xd8" and jpeg[-2:] == b"\xff\xd9" and len(jpeg) > 5000, f"a picture: {len(jpeg)} bytes from {path}")
    check(one.digest("GET", path.replace("hall", "dome"))[0] == 404 and one.send("GET", path)[0] == 401, "not without a login, and not of other cameras")
    far = simulated.OnvifClient(port, tokens["viewer"], source="127.0.0.2")
    check(far.digest("GET", path)[0] == 200 and far.digest("GET", path.replace("hall", "dome"))[0] == 403 and value(guard.call("media2", "GetSnapshotUri", "<ProfileToken>dome</ProfileToken>")[1], "Uri").startswith("https://"), "of encrypted cameras only over HTTPS")
    status, data, _ = b.request("GET", f"/onvif/snapshot/dock.jpg?token={tokens['viewer']}", cookie=False)
    check(status == 200 and data[:2] == b"\xff\xd8", "one of an H.265 camera over HTTPS")

    # ---- moving
    profile = "<ProfileToken>dome</ProfileToken>"
    velocity = '<Velocity><tt:PanTilt x="0.5" y="-0.25"/><tt:Zoom x="0"/></Velocity>'
    for action, content in (("ContinuousMove", profile + velocity), ("GotoPreset", profile + "<PresetToken>1</PresetToken>"), ("SetPreset", profile), ("Stop", profile)):
        status, answer = viewer.call("ptz", action, content)
        check(status == 400 and "OperationProhibited" in answer, f"{action} needs a token with control")
    check(not device.moves, "nothing has reached the camera")
    status, answer = guard.call("ptz", "ContinuousMove", profile + velocity + "<Timeout>PT4S</Timeout>")
    began = time.monotonic()
    check(status == 200 and [m[1:] for m in device.moves] == [("ContinuousMove", [0.5, -0.25, 0.0])], f"moved: {device.moves}")
    check(guard.call("ptz", "ContinuousMove", "<ProfileToken>hall</ProfileToken>" + velocity)[0] == 500, "a camera that cannot be moved")
    status, answer = guard.call("ptz", "GetNodes")
    check(re.findall(r'PTZNode token="(\w+)"', answer) == ["dome"] and "ContinuousPanTiltVelocitySpace" in answer and value(answer, "HomeSupported") == "true", "what it can do")

    # ---- events, while it still moves
    motion = '<TopicExpression xmlns="http://docs.oasis-open.org/wsn/b-2" Dialect="http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet">tns1:RuleEngine/CellMotionDetector//.|tns1:Device/Trigger/DigitalInput</TopicExpression>'
    content = '<MessageContent xmlns="http://docs.oasis-open.org/wsn/b-2" Dialect="http://www.onvif.org/ver10/tev/messageContentFilter/ItemFilter">{}</MessageContent>'
    subscriptions = {"all": (guard, guard.subscribe()), "motion": (viewer, viewer.subscribe(motion)), "one": (one, one.subscribe()),
                     "hall": (viewer, viewer.subscribe(content.format('boolean(//tt:SimpleItem[@Name="Source" and @Value="hall"])')))}
    first = {k: client.pull(at) for k, (client, at) in subscriptions.items()}
    states = {(t, i.get("Source") or i.get("VideoSourceConfigurationToken")): (o, i.get("State") or i.get("IsMotion")) for t, o, i in first["all"]}
    check(states == {("VideoSource/MotionAlarm", "dome"): ("Initialized", "false"), ("RuleEngine/CellMotionDetector/Motion", "dome"): ("Initialized", "false"), **{("VideoSource/SignalLoss", x): ("Initialized", "false") for x in ("dome", "hall", "dock")}}, f"states at the beginning: {states}")
    check([t for t, _, _ in first["motion"]] == ["RuleEngine/CellMotionDetector/Motion"] and all(i["Source"] == "hall" for k in ("one", "hall") for _, _, i in first[k]) and len(first["one"]) == len(first["hall"]) == 1, f"filters: {first['motion']} {first['one']} {first['hall']}")
    check(viewer.subscribe(content.format("count(//*)")).count("InvalidFilter") == 1, "a filter that is not supported is refused")
    device.report("RuleEngine/CellMotionDetector/Motion", {"IsMotion": "true"})
    begun = time.monotonic()
    news = guard.pull(subscriptions["all"][1], 10)
    check([(t, o, i.get("State") or i.get("IsMotion")) for t, o, i in news] == [("VideoSource/MotionAlarm", "Changed", "true"), ("RuleEngine/CellMotionDetector/Motion", "Changed", "true")] and time.monotonic() - begun < 1.5, f"motion after {time.monotonic() - begun:.2f} s: {news}")
    device.report("Device/Trigger/DigitalInput", {"LogicalState": "true"}, {"InputToken": "Door 1"})
    device.report("RuleEngine/LineDetector/Crossed", {"ObjectId": "15"}, {"Rule": "Fence"})
    device.report("RuleEngine/CellMotionDetector/Motion", {"IsMotion": "false"})
    time.sleep(1)
    news = guard.pull(subscriptions["all"][1])
    short = [(t.split("/")[-1], o, i.get("InputToken") or i.get("Rule"), i.get("LogicalState") or i.get("State") or i.get("IsMotion")) for t, o, i in news]
    check(short == [("DigitalInput", "Changed", "dome/Door 1", "true"), ("Crossed", "", "Fence", None), ("MotionAlarm", "Changed", None, "false"), ("Motion", "Changed", "motion", "false")], f"more events: {short}")
    news = viewer.pull(subscriptions["motion"][1])
    check([t.split("/")[-1] for t, _, _ in news] == ["Motion", "DigitalInput", "Motion"], f"filtered: {news}")
    check(one.pull(subscriptions["one"][1], 1) == [], "nothing for a token without this camera")
    status, answer = viewer.call("events", "PullMessages", "<Timeout>PT1S</Timeout><MessageLimit>1</MessageLimit>", subscriptions["all"][1])
    check(status == 400, "a subscription belongs to its token")
    action = "http://www.onvif.org/ver10/events/wsdl/PullPointSubscription/PullMessages"
    answer = guard.call("events", "PullMessages", "<Timeout>PT0S</Timeout><MessageLimit>1</MessageLimit>", subscriptions["all"][1], header=f'<a:Action xmlns:a="http://www.w3.org/2005/08/addressing">{action}Request</a:Action><a:MessageID xmlns:a="http://www.w3.org/2005/08/addressing">urn:uuid:7</a:MessageID>')[1]
    check(value(answer, "Action") == action + "Response" and value(answer, "RelatesTo") == "urn:uuid:7", "answers say what they belong to")
    check(guard.call("events", "Renew", "<TerminationTime>PT5M</TerminationTime>", subscriptions["all"][1])[0] == 200, "renewed")

    while time.monotonic() < began + 4.7:
        time.sleep(0.05)
    check([m[1] for m in device.moves] == ["ContinuousMove", "Stop"] and 3.7 < device.moves[1][0] - began < 4.5, f"it has moved for {device.moves[-1][0] - began:.1f} s with one command")
    status, answer = guard.call("ptz", "SetPreset", profile + "<PresetName>Door &amp; yard</PresetName>")
    preset = value(answer, "PresetToken")
    check(preset == "3" and 'token="3"><tt:Name>Door &amp; yard<' in guard.call("ptz", "GetPresets", profile)[1].replace("&amp;amp;", "&amp;"), f"a new position: {preset}")
    done = [guard.call("ptz", x, profile + f"<PresetToken>{preset}</PresetToken>")[0] for x in ("GotoPreset", "RemovePreset", "GotoPreset")] + [guard.call("ptz", "GotoHomePosition", profile)[0]]
    check(done == [200, 200, 500, 200], f"to it, away with it, home: {done}")

    # ---- a camera fails
    hall.kill()
    start, news = time.time(), []
    while time.time() - start < 15 and not news:
        news = one.pull(subscriptions["one"][1])
    check([(t, i) for t, _, i in news] == [("VideoSource/SignalLoss", {"Source": "hall", "State": "true"})], f"the loss of the signal after {time.time() - start:.1f} s: {news}")
    check(guard.call("events", "Unsubscribe", "", subscriptions["all"][1])[0] == 200 and guard.call("events", "PullMessages", "<Timeout>PT1S</Timeout><MessageLimit>1</MessageLimit>", subscriptions["all"][1])[0] == 400, "the end of a subscription")

    # ---- another relay takes the camera like any ONVIF camera: with video, control, events and sound
    where = {"device": f"http://127.0.0.1:{port}/onvif/camera/dome/device_service", "user": "relay", "password": tokens["guard"], "verify_tls": True}
    streams = c.api("POST", "/api/onvif/streams", where)["profiles"]
    check(len(streams) == 1 and streams[0]["codec"] == "H.264" and streams[0]["ptz"] and streams[0]["audio"] == "G.711", f"another relay asks for the streams: {[dict(s, url='') for s in streams]}")
    c.add("dome", {"type": "pull", "url": streams[0]["url"].replace("127.0.0.1", HOST)}, {"encrypt": True}, control={"url": where["device"], "user": "relay", "password": tokens["guard"], "profile": "dome"})
    c.wait(["dome"])
    own = c.token(control=True)
    end = time.time() + 15
    while time.time() < end:
        state = c.ask("GET", "/control/dome", token=own)[1]["control"]
        if state["ptz"] and state["events"] and state["talk"]:
            break
        time.sleep(0.2)
    check(bool(state["ptz"]) and state["events"] and state["talk"], f"it can do everything: {state}")
    c.ask("POST", "/control/dome", {"action": "move", "x": -1, "y": 0, "zoom": 0}, own)
    c.ask("POST", "/control/dome", {"action": "stop"}, own)
    check([m[1:] for m in device.moves[-2:]] == [("ContinuousMove", [-1.0, 0.0, 0.0]), ("Stop", "")], f"moved: {device.moves[-2:]}")
    device.report("RuleEngine/CellMotionDetector/Motion", {"IsMotion": "true"})
    news = c.ask("GET", f"/control/dome?after={state['last_event']}&wait=8", token=own)[1]["events"]
    check([(e["kind"], e["active"]) for e in news][:1] == [("motion", True)], f"events: {news}")
    status, j = c.ask("POST", "/control/dome/talk", {}, own)
    if check(status == 201, f"speaking begins: {j}"):
        begin, sent = time.monotonic(), 0
        while sent < 2.5 * 8000:
            piece = simulated.alaw_tone(0.1, at=sent)
            c.ask("POST", f"/control/dome/talk/{j['session']}", piece, own, "audio/PCMA")
            sent += len(piece)
            if sent == 8000:
                check(b.ask("GET", "/control/dome", token=tokens["viewer"])[1]["speaker"]["who"] == "Guard", "the first relay knows who speaks")
            time.sleep(max(0, begin + sent / 8000 - time.monotonic()))
        c.ask("DELETE", f"/control/dome/talk/{j['session']}", token=own)
        time.sleep(1)
        length, share, pause = speaker.tone()
        check(2.2 < length < 2.6 and share > 0.9 and pause < 0.25, f"the camera hears {length:.2f} s through RTSP, {share * 100:.0f} % of it the tone, longest pause {pause * 1000:.0f} ms")
        check(b.ask("GET", "/control/dome", token=tokens["viewer"])[1]["speaker"] is None, "the conversation has ended")

    b.add("porch", {"type": "pull", "url": f"rtsp://{login}:{speaker.port}/live/feed"}, {"encrypt": False}, control={"events": False})
    b.wait(["porch"])
    end = time.time() + 10
    while time.time() < end and not b.ask("GET", "/control/porch", token=tokens["viewer"])[1]["control"]["talk"]:
        time.sleep(0.2)
    speaker.heard, speaker.times = b"", []
    answers = simulated.speak_over_udp(b.ports["rtsp"], "/live/porch", tokens["guard"], 2)
    time.sleep(0.8)
    length, share, pause = speaker.tone()
    check(answers == [401, 200, 200, 200, 200] and 1.7 < length < 2.1 and share > 0.9 and pause < 0.25, f"sound in UDP packets: {answers}, {length:.2f} s, {share * 100:.0f} % of it the tone")
    check(simulated.speak_over_udp(b.ports["rtsp"], "/live/porch", tokens["viewer"], 1) == [401, 551], "not with a token for viewing")

    with socket.create_connection(("127.0.0.1", b.ports["rtsp"]), timeout=10) as s:  # one connection, two cameras: hall has no loudspeaker
        both = []
        for camera_id in ("porch", "hall"):
            s.sendall(f"DESCRIBE rtsp://127.0.0.1/live/{camera_id}?token={tokens['guard']} RTSP/1.0\r\nCSeq: 1\r\nRequire: www.onvif.org/ver20/backchannel\r\n\r\n".encode())
            time.sleep(0.5)
            both.append(s.recv(65536).split()[1])
    check(both == [b"200", b"551"], f"the permission to speak is for one camera: {both}")

    def describe(token):
        with b.tls.wrap_socket(socket.create_connection((HOST, b.ports["rtsps"])), server_hostname=HOST) as s:
            s.settimeout(10)
            s.sendall(f"DESCRIBE rtsps://{HOST}/live/dome?token={token} RTSP/1.0\r\nCSeq: 1\r\nRequire: www.onvif.org/ver20/backchannel\r\n\r\n".encode())
            return s.recv(20) + s.recv(65536)
    allowed, refused = describe(tokens["guard"]), describe(tokens["viewer"])
    check(b" 200 " in allowed and b"a=sendonly" in allowed and b" 551 " in refused and b"Unsupported: www.onvif.org/ver20/backchannel" in refused, "speaking needs a token with control")

    # ---- settings
    b.api("PUT", "/api/settings", dict(b.api("GET", "/api/settings"), discovery=False))
    time.sleep(1)
    check(here not in simulated.search() and guard.call("device", "GetDiscoveryMode")[1].count("NonDiscoverable") == 1, "no longer found")
    before = value(guard.call("device", "GetDeviceInformation")[1], "SerialNumber")
    texts = "".join((r.dir / "settings.json").read_text() for r in (a, b, c)) + "".join((tmp / f"{n}.log").read_text(errors="replace") for n in "abc")
    check(not any(t in texts for t in tokens.values()) and simulated.PASSWORD not in texts, "no passwords in files and logs")
    b.process.terminate()
    code = b.process.wait(timeout=20)
    check(code == 0 or os.name == "nt", f"the relay stops cleanly ({code})")
    b.start()
    check(value(guard.call("device", "GetDeviceInformation")[1], "SerialNumber") == before, "after a restart it is the same device")


# ---------------------------------------------------------------- Qt interface
def local():
    ndi = tmp / "ndi"
    ndi.mkdir()
    simulation = {"CAMERA_RELAYER_TEST_DEVICE": "1", "CAMERA_RELAYER_NDI": str(Path(program).with_name("fake_ndi" + (".dll" if os.name == "nt" else ".so"))), "FAKE_NDI_DIR": str(ndi)}
    a, b, c = Relay("a", env=simulation), Relay("b", env=simulation), Relay("c")
    plain = {"encrypt": False}

    # ---- devices of this computer
    found = a.api("POST", "/api/devices/find", {})
    test = next((d for d in found["devices"] if d["id"] == "test"), {})
    check([(m["width"], m["height"], m["fps"]) for m in test.get("modes", [])] == [(1280, 720, [25, 10]), (640, 480, [25])] and "microphones" in found, f"devices found: {[d['name'] for d in found['devices']]}")
    for text, body in {"Choose": {}, "both": {"device": "test", "width": 640}}.items():
        status, answer, _ = a.request("POST", "/api/cameras", {"id": "x", "input": {"type": "device", **body}})
        check(status == 400 and text in answer.decode(), f"refused: {answer.decode()}")
    status, answer, _ = a.request("POST", "/api/cameras", {"id": "x", "input": {"type": "device", "device": "test"}, "outputs": {"ndi": True}})
    check(status == 400 and "not encrypted" in answer.decode(), f"NDI needs a camera without encryption: {answer.decode()}")
    a.add("desk", {"type": "device", "device": "test"}, plain, name="Desk PTZ", outputs={"ndi": True})
    a.add("small", {"type": "device", "device": "test", "width": 640, "height": 480}, {"encrypt": True, "rotate_seconds": 10})
    a.add("missing", {"type": "device", "device": "/dev/video99"}, plain)
    a.add("wrong", {"type": "device", "device": "test", "width": 123, "height": 45}, plain)
    a.wait(["desk", "small"])

    # ---- NDI
    sources = b.api("POST", "/api/ndi/find", {})
    check([s["name"] for s in sources] == ["TESTER (Desk PTZ)"], f"NDI sources found: {sources}")
    status, answer, _ = c.request("POST", "/api/ndi/find", {})
    check(status == 400 and "ndi.video" in answer.decode(), f"without the library: {answer.decode()}")
    b.add("far", {"type": "ndi", "device": "TESTER (Desk PTZ)"}, {"encrypt": True})
    b.add("nobody", {"type": "ndi", "device": "NOBODY (Nothing)"}, plain)
    c.add("far", {"type": "ndi", "device": "TESTER (Desk PTZ)"}, plain)
    b.wait(["far"])
    time.sleep(4)
    cams = a.cameras()
    check("not connected" in cams["missing"]["error"] and "size or format" in cams["wrong"]["error"], f"errors of devices: {cams['missing']['error']}; {cams['wrong']['error']}")
    for relay, id, size, kind in ((a, "desk", (1280, 720), "device"), (a, "small", (640, 480), "device"), (b, "far", (1280, 720), "ndi")):
        cam = relay.cameras()[id]
        v, s = cam["tracks"]
        check(cam["state"] == "live" and cam["protocol"] == kind and (v["width"], v["height"]) == size and v["codec"] in ("rawvideo", "wrapped_avframe") and s["codec"].startswith("pcm") and cam["converted"] and 22 < cam["fps"] < 28 and cam["left_out"] < 10, f"'{id}': {v['codec']} {v['width']}x{v['height']}, {cam['fps']} fps, {cam['left_out']} left out")
    check("no NDI source" in b.cameras()["nobody"]["error"] and "ndi.video" in c.cameras()["far"]["error"], "errors of NDI")
    shown = next(p for p in a.cameras()["desk"]["push"] if p["id"] == "ndi")
    check(shown["state"] == "running" and shown["receivers"] == 1 and "TESTER (Desk PTZ)" in shown["target"], f"the camera as an NDI source: {shown}")

    def record(relay, id, seconds=4):
        out = tmp / f"{id}.mkv"
        ffmpeg("-rtsp_transport", "tcp", "-ca_file", relay.rootfile, "-i", f"rtsp{'s' if id != 'desk' else ''}://{HOST}:{relay.ports['rtsps' if id != 'desk' else 'rtsp']}/live/{id}?token={relay.token(id)}", "-t", seconds, "-c", "copy", out).wait(timeout=25)
        p = subprocess.run([FFMPEG, "-v", "info", "-i", str(out), "-af", "volumedetect", "-f", "null", "-"], env=ENV, capture_output=True, text=True).stderr
        frames, volume = int((re.findall(r"frame= *(\d+)", p) or [0])[-1]), float((re.findall(r"mean_volume: (-?[\d.]+)", p) or [-99])[0])
        verified = subprocess.run([program, "--verify", str(out), "--root", str(relay.rootfile)], env=ENV, capture_output=True, text=True).stdout
        check(frames > seconds * 25 * 0.85 and volume > -40 and "valid" in verified.lower() and "invalid" not in verified.lower(), f"recording of '{id}': {frames} pictures, {volume} dB, {verified.strip()[-60:]}")
    together(lambda: record(a, "desk"), lambda: record(a, "small"), lambda: record(b, "far"))

    # ---- moving over NDI: left is positive there
    guard = b.token(control=True)
    go = lambda **command: b.ask("POST", "/control/far", command, guard)
    check(until(lambda: b.ask("GET", "/control/far", token=guard)[1]["control"]["ptz"]) is not None, "the NDI camera can be moved")
    go(action="move", x=0.5, y=-1, zoom=0.25)
    go(action="stop")
    go(action="goto", preset="3")
    go(action="save", preset="4", name="Position 4")
    moves = (ndi / "moves.txt").read_text().split("\n")
    check(moves == ["move -0.500000 -1.000000", "zoom 0.250000", "move 0.000000 0.000000" if "move 0.0" in moves[2] else "move -0.000000 0.000000", "zoom 0.000000", "recall 3", "store 4", ""], f"moves: {moves}")
    status, j = go(action="save", name="Door")
    check(status == 400 and "Position 1" in j["error"], f"NDI only has numbers: {j}")

    # ---- the source goes and comes back
    desk = a.api("GET", "/api/cameras/desk")
    desk["enabled"] = False
    a.api("PUT", "/api/cameras/desk", desk)
    check(until(lambda: "no NDI source" in b.cameras()["far"]["error"]), "the NDI source is gone")
    desk["enabled"] = True
    a.api("PUT", "/api/cameras/desk", desk)
    b.wait(["far"], 20)
    for r in (a, b, c):
        r.process.terminate()
        code = r.process.wait(timeout=20)
        check(code == 0 or os.name == "nt", f"relay {r.name} stops cleanly ({code})")


def gb28181():
    own, password = "34020000002000000001", "register 123"
    a = Relay("a", gb28181={"enabled": True, "id": own, "password": password, "media_port": udp_block(40)})
    server = (own, a.ports["sip"])
    h264, h265 = elementary("h264"), elementary("h265")
    dome = gb.Camera("34020000001320000101", server, password, h264, shuffle=True)
    shaky = gb.Camera("34020000001320000102", server, password, h264, sound=False, lose=400)
    yard, park, alarm = "34020000001310000201", "34020000001310000202", "34020000001340000203"
    recorder = gb.Camera("34020000001180000200", server, password, h265, tcp=True, channels={yard: "后院", park: "Car park", alarm: "Alarm input"})

    # ---- registration
    stranger = gb.Camera("34020000001320000199", server, "wrong", h264)
    check(stranger.register().status == 401, "a camera with a wrong password is refused")
    check(stranger.keepalive().status == 403 and stranger.alarm(stranger.id, 5, 2).status == 403, "and so are its messages")
    first = dome.register()
    check(first.status == 200 and re.match(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}$", first["Date"]) and shaky.register().status == 200 and recorder.register().status == 200, f"the others are accepted and get the time: {first['Date']}")
    found = until(lambda: (lambda f: f if sum(len(d["cameras"]) for d in f) >= 4 else None)(a.api("POST", "/api/gb28181/find", {})["devices"]), 8) or []
    names = {c["id"]: c["name"] for d in found for c in d["cameras"]}
    check(names == {dome.id: "Camera 101", shaky.id: "Camera 102", yard: "后院", park: "Car park"} and all(d["name"] == "设备" and d["online"] for d in found), f"what has registered: {names}")

    # ---- video
    add = lambda id, device, channel, way, **more: a.add(id, {"type": "gb28181", "device": device.id, "channel": channel, "media": way, **more}, {"encrypt": True})
    add("dome", dome, dome.id, "udp")
    add("shaky", shaky, shaky.id, "udp")
    add("yard", recorder, yard, "tcp")
    add("park", recorder, park, "tcp-active", stream=1)
    simple = gb.Camera("34020000001320000103", server, password, h264, tcp=True, simple=True)
    simple.register()
    add("simple", simple, simple.id, "tcp")
    a.wait(["dome", "shaky", "yard", "park", "simple"])
    # They begin with what has come while FFmpeg looked at the stream.
    until(lambda: all(20 < c["fps"] < 30 for c in a.cameras().values()), 15)
    cams = a.cameras()
    for id, codecs in {"dome": ["h264", "pcm_alaw"], "shaky": ["h264"], "simple": ["h264", "pcm_alaw"], "yard": ["hevc", "pcm_alaw"], "park": ["hevc", "pcm_alaw"]}.items():
        c = cams[id]
        check([t["codec"] for t in c["tracks"]] == codecs and 20 < c["fps"] < 30 and c["tracks"][0]["width"] == 640, f"'{id}': {[t['codec'] for t in c['tracks']]}, {c['fps']} fps")
    subject, sdp = dome.invites[0]["Subject"], dome.invites[0].body.decode()
    check(subject.split(":")[0] == dome.id and subject.split(",")[1].startswith(own) and re.search(r"y=0\d{9}\r\n", sdp) and "streamnumber:1" in recorder.invites[-1].body.decode() + recorder.invites[0].body.decode(), f"the call: {subject}")
    out = tmp / "dome.mkv"
    ffmpeg("-rtsp_transport", "tcp", "-ca_file", a.rootfile, "-i", f"rtsps://{HOST}:{a.ports['rtsps']}/live/dome?token={a.token('dome')}", "-t", 3, "-c", "copy", out).wait(timeout=20)
    bad = subprocess.run([FFMPEG, "-v", "error", "-i", str(out), "-f", "null", "-"], env=ENV, capture_output=True, text=True).stderr
    verified = subprocess.run([program, "--verify", str(out), "--root", str(a.rootfile)], env=ENV, capture_output=True, text=True).stdout
    check(out.exists() and not bad and "valid" in verified.lower(), f"packets in the wrong order do no harm: {bad[:200]} {verified.strip()[-80:]}")

    # ---- moving
    control = a.token(name="Guard", control=True)
    state = lambda id: a.ask("GET", f"/control/{id}", token=control)[1]["control"]
    go = lambda id, **command: a.ask("POST", f"/control/{id}", command, control)
    ready = until(lambda: (state("dome")["ptz"] or {}).get("presets"))
    check([p["name"] for p in ready or []] == ["大门", "Car park"] and state("park")["ptz"] is None, f"saved positions: {ready}, and a fixed camera cannot be moved")
    check(go("dome", action="move", x=1, y=0, zoom=0)[0] == 200 and dome.moves[-1][1:] == (dome.id, 0x01, 255, 0, 0), f"to the right: {dome.moves[-1:]}")
    go("dome", action="move", x=-0.5, y=0.2, zoom=-1)
    begun = dome.moves[-1][0]
    check(dome.moves[-1][2:] == (0x02 | 0x08 | 0x20, 128, 51, 0xF0), f"left, up and away: {dome.moves[-1:]}")
    until(lambda: dome.moves[-1][2] == 0, 5)
    check(dome.moves[-1][2:] == (0, 0, 0, 0) and 2 < dome.moves[-1][0] - begun < 3.2, "it stops when nobody goes on")
    go("dome", action="goto", preset="7")
    check(dome.moves[-1][2:] == (0x82, 0, 7, 0), "to a saved position")
    go("dome", action="save", name="New")
    check(dome.moves[-1][2:] == (0x81, 0, 2, 0) and "Preset 2" in [p["name"] for p in state("dome")["ptz"]["presets"]], "a new one gets a free number")

    # ---- alarms
    check(until(lambda: "Alarm" in dome.subscribed), "the relay subscribes to alarms")
    last = state("dome")["last_event"]
    dome.alarm(dome.id, 5, 2, "区域 1")
    dome.alarm(dome.id, 5, 2, "区域 1")
    recorder.alarm(park, 2, 1)
    news = a.ask("GET", f"/control/dome?after={last}&wait=5", token=control)[1]["events"]
    other = until(lambda: a.ask("GET", "/control/park", token=control)[1]["control"]["last_event"])
    check([(e["kind"], e["text"]) for e in news] == [("motion", "Motion: 区域 1")] and other == 1 and state("yard")["last_event"] == 0, f"alarms: {news}")
    check(until(lambda: any(m.xml("CmdType") == "Alarm" and "OK" in m.xml("Result") for m in dome.log)), "and are confirmed")

    # ---- speaking
    status, j = a.ask("POST", "/control/dome/talk", {}, control)
    if check(status == 201, f"speaking: {j}"):
        start = time.monotonic()
        for i in range(20):
            a.ask("POST", f"/control/dome/talk/{j['session']}", simulated.alaw_tone(0.1, at=i * 800), control, "audio/PCMA")
            time.sleep(max(0, start + (i + 1) / 10 - time.monotonic()))
        a.ask("DELETE", f"/control/dome/talk/{j['session']}", token=control)
        time.sleep(0.6)
        expected = simulated.alaw_tone(2)
        same = sum(abs(simulated.alaw(x) - simulated.alaw(y)) < 600 for x, y in zip(dome.heard[320:], expected[320:]))
        check(14000 < len(dome.heard) < 16400 and same > 0.95 * (len(dome.heard) - 400), f"the camera hears {len(dome.heard) / 8000:.2f} s, {same} of {len(dome.heard) - 320} values as they were")
    recorder.deaf = True
    status, j = a.ask("POST", "/control/yard/talk", {}, control)
    check(status == 409 and "loudspeaker" in j["error"], f"a camera without a loudspeaker: {j}")

    # ---- a camera that answers no questions
    listed = lambda: next(([c["id"] for c in d["cameras"]] for d in a.api("POST", "/api/gb28181/find", {})["devices"] if d["id"] == simple.id), None)
    check(until(listed, 12) == [simple.id], f"a camera that answers no questions is listed as itself: {listed()}")

    # ---- interruptions
    calls = len(dome.invites)
    dome.hang_up()
    check(until(lambda: len(dome.invites) > calls and a.cameras()["dome"]["state"] == "live", 15), "after the camera has ended the call it is called again")
    shaky.register(0)
    shaky.silence()
    check(until(lambda: "not reachable" in a.cameras()["shaky"]["error"], 20), f"a camera that signs off: {a.cameras()['shaky']['error']}")
    shaky.register()
    a.wait(["shaky"])
    a.process.terminate()
    code = a.process.wait(timeout=20)
    check(code == 0 or os.name == "nt", f"the relay stops cleanly ({code})")
    check(os.name == "nt" or until(lambda: not dome.calls and not recorder.calls, 3), "and ends its calls")
    a.start()
    a.wait(["dome"], 20)
    check(sum(m.method == "REGISTER" for m in dome.log) == 0, "after a restart it still knows the camera")
    files = (a.dir / "settings.json").read_text() + (tmp / "a.log").read_text(errors="replace")
    check(password not in files, "the password is not in files and logs")


def platforms():
    b = Relay("b", gb28181={"enabled": True, "id": "34020000002000000009", "media_port": udp_block(40)})
    b.add("feed", push_input("feed"), {"encrypt": False, "sign": "off", "require_token": False})
    b.add("secret", push_input("secret"), {"encrypt": True})
    rtsp_camera(b, "feed", "h264")
    rtsp_camera(b, "secret", "h264", "s")
    b.wait(["feed", "secret"])
    speaker = simulated.TalkingCamera(b.ports["rtsp"])
    onvif = simulated.OnvifCamera("Dome", "", True)
    login = f"{simulated.USER}:{simulated.PASSWORD.replace(':', '%3A')}@127.0.0.1"
    b.add("dome", {"type": "pull", "url": f"rtsp://{login}:{speaker.port}/live/feed"}, {"encrypt": False}, name="圆顶 Dome", control={"url": f"127.0.0.1:{onvif.port}"})
    b.wait(["dome"])
    until(lambda: b.cameras()["dome"]["control"]["ptz"] and b.cameras()["dome"]["control"]["talk"])
    trusted, watching, strict = gb.Platform("11000000002000000001", "p1 secret"), gb.Platform("12000000002000000002", "p2 secret", "SM3"), gb.Platform("13000000002000000003", "p3 secret")
    plain = gb.Platform("14000000002000000004", "p4 secret")  # has no list of cameras, like SRS
    link = lambda p, device, password, **more: {"host": "127.0.0.1", "port": p.port, "server_id": p.id, "device_id": device, "password": password, "channels": [{"camera": c} for c in ("feed", "secret", "dome")], **more}
    device = "34020000001180000009"
    settings = b.api("GET", "/api/settings")
    settings["gb28181"]["platforms"] = [link(trusted, device, "p1 secret", control=True), link(watching, device, "p2 secret", transport="tcp"), link(strict, device, "not this"),
                                        dict(link(plain, device, "p4 secret", transport="tcp"), channels=[{"camera": "feed"}])]
    b.api("PUT", "/api/settings", settings)
    check(until(lambda: trusted.devices and watching.devices and plain.devices and trusted.keepalives and watching.keepalives), "the relay registers with two platforms, over UDP with MD5 and over TCP with SM3")
    links = {l["name"]: l for l in b.api("GET", "/api/status")["gb28181"]["platforms"]}
    check(strict.failures == 1 and [l["state"] for l in b.api("GET", "/api/status")["gb28181"]["platforms"]] == ["registered", "registered", "connecting", "registered"] and "password" in b.api("GET", "/api/status")["gb28181"]["platforms"][2]["error"], f"one refuses the password, and is not asked again and again: {strict.failures}")
    listed = {}
    for m in trusted.query(device, "Catalog", want=3):
        listed[re.findall(r"<Item>\s*<DeviceID>(\d+)", m.text())[0]] = (m.xml("Name"), m.xml("Status"), m.xml("PTZType"))
    ids = {n: id for id, (n, _, _) in listed.items()}
    check(sorted(listed.values()) == sorted([("feed", "ON", "3"), ("secret", "OFF", "3"), ("圆顶 Dome", "ON", "1")]), f"the cameras of the relay: {listed}")
    check(trusted.query(device, "DeviceInfo")[0].xml("Result") == "OK" and watching.query(device, "DeviceStatus")[0].xml("Online") == "ONLINE" and trusted.query(device, "RecordInfo", ids["feed"])[0].xml("SumNum") == "0", "answers about the device")

    def video(platform, way):
        status, data, whole = platform.play(device, ids["feed"], way, 4)
        parts, types = gb.unpack(data)
        times = [t for id, t, _ in parts if id == 0xE0 and t is not None]
        raw = tmp / f"{platform.id}-{way}.h264"
        raw.write_bytes(b"".join(d for id, _, d in parts if id == 0xE0))
        p = subprocess.run([FFMPEG, "-v", "info", "-f", "h264", "-i", str(raw), "-f", "null", "-"], env=ENV, capture_output=True, text=True).stderr
        frames = int((re.findall(r"frame= *(\d+)", p) or ["0"])[-1])
        sound = b"".join(d for id, _, d in parts if id == 0xC0)
        steady = all(2000 < y - x < 6000 for x, y in zip(times, times[1:]))
        check(status == 200 and whole and types == {0xE0: 0x1B, 0xC0: 0x90} and frames >= 90 and steady and len(sound) > 24000 and "error" not in p.lower(), f"{way} to platform {platform.id[:2]}: {frames} pictures, {len(sound) / 8000:.1f} s of sound, {types}")
    together(*(lambda p=p, way=way: video(p, way) for p in (trusted, watching) for way in ("udp", "tcp", "tcp-active")))
    status, data, whole = plain.play(device, device, "tcp", 2)
    check(status == 200 and whole and len(data) > 50000 and trusted.play(device, device, "tcp", 1)[0] == 404, f"a platform that calls the device gets its only camera, but not one of several: {status}, {len(data)} bytes")
    check(trusted.play(device, ids["secret"], "udp", 1)[0] == 404, "an encrypted camera is refused, because GB/T 28181 is not encrypted")
    check(trusted.play(device, ids["feed"], "udp", 1, "Playback")[0] == 488, "there are no recordings")

    # ---- control by the platform
    order = lambda p, *code: p.query(device, "DeviceControl", ids["圆顶 Dome"], f"<PTZCmd>{bytes([*code, sum(code) & 255]).hex().upper()}</PTZCmd>\r\n", "Control", 0)
    order(watching, 0xA5, 0x0F, 1, 0x01, 128, 0, 0)
    time.sleep(1)
    check(not onvif.moves, "a platform without the right cannot move the camera")
    order(trusted, 0xA5, 0x0F, 1, 0x0A, 255, 51, 0)
    until(lambda: onvif.moves)
    check(onvif.moves and onvif.moves[-1][1:] == ("ContinuousMove", [-1.0, 0.2, 0.0]), f"the other one can: {onvif.moves[-1:]}")
    order(trusted, 0xA5, 0x0F, 1, 0, 0, 0, 0)
    until(lambda: onvif.moves[-1][1] == "Stop")
    order(trusted, 0xA5, 0x0F, 1, 0x82, 0, 2, 0)
    until(lambda: onvif.moves[-1][1] == "GotoPreset")
    check([m[1] for m in onvif.moves] == ["ContinuousMove", "Stop", "GotoPreset"], f"until it says stop, and to a position: {[m[1:] for m in onvif.moves]}")
    answer = trusted.query(device, "PresetQuery", ids["圆顶 Dome"])[0].text()
    check(re.findall(r"<PresetID>(\d+)</PresetID>\s*<PresetName>(.*?)</", answer) == [("1", "Gate"), ("2", "Car park")], "the platform gets the saved positions")
    a2 = watching.ask("SUBSCRIBE", watching.devices[device], device, headers=[("Event", "presence"), ("Expires", 600), ("Content-Type", gb.TYPE)], body=gb.xml("Query", "Alarm", 3, device).encode())
    a3 = watching.ask("SUBSCRIBE", watching.devices[device], device, headers=[("Event", "Catalog"), ("Expires", 600), ("Content-Type", gb.TYPE)], body=gb.xml("Query", "Catalog", 4, device).encode())
    onvif.report("RuleEngine/LineDetector/Crossed", {"ObjectId": "15"}, {"Rule": "Fence"})
    until(lambda: trusted.alarms and watching.alarms)
    check(a2.status == a3.status == 200 and trusted.alarms == [("MESSAGE", ids["圆顶 Dome"], "5", "5", "Line crossed (Fence)")] and watching.alarms == [("NOTIFY", ids["圆顶 Dome"], "5", "5", "Line crossed (Fence)")], f"alarms go to both: {trusted.alarms} {watching.alarms}")
    check(watching.say(device, ids["圆顶 Dome"], 0) == "ERROR" and trusted.say(device, ids["圆顶 Dome"], 2) == "OK", "only one may speak")
    until(lambda: speaker.ended, 5)
    length, share, pause = speaker.tone()
    check(1.5 < length < 2.1 and share > 0.9 and pause < 0.25, f"the camera hears {length:.2f} s of it, {share * 100:.0f} % the tone")
    camera = b.api("GET", "/api/cameras/feed")
    camera["security"]["encrypt"] = True
    b.api("PUT", "/api/cameras/feed", camera)
    check(until(lambda: (ids["feed"] in [c[1][:0] or c[0] for c in watching.changes]) or any("OFF" in e for _, e in watching.changes)), f"a change is reported: {watching.changes}")
    check(trusted.play(device, ids["feed"], "udp", 1)[0] == 404, "a camera that is encrypted now is not sent any more")
    b.process.terminate()
    b.process.wait(timeout=20)
    check(os.name == "nt" or (not trusted.devices and not watching.devices), "the relay signs off when it ends")


def ui():
    a = Relay("a")
    test = str(Path(program).with_name("relay_ui_test" + EXE))
    env = dict(ENV) if os.environ.get("DISPLAY") or os.name == "nt" else dict(ENV, QT_QPA_PLATFORM="offscreen")
    fresh = tmp / "fresh"
    fresh.mkdir()
    (fresh / "settings.json").write_text(json.dumps({"server": {"name": "fresh", "bind": "127.0.0.1", "ports": free_ports(), "discovery": False}}))
    first = subprocess.Popen([test, "--first-start"], env=dict(env, CAMERA_RELAYER_DATA=str(fresh)), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    processes.append(first)
    listed = threading.Thread(target=lambda: ui_sources(test, env))
    listed.start()
    feed = Relay("feed")
    feed.add("feed", push_input("feed"), {"encrypt": False, "sign": "off", "require_token": False})
    rtsp_camera(feed, "feed", "h264")
    speaker = simulated.TalkingCamera(feed.ports["rtsp"])
    yard = simulated.OnvifCamera("Yard", f"rtsp://192.0.2.7:{speaker.port}/live/feed", True)
    p = subprocess.Popen([test, f"http://127.0.0.1:{a.ports['http']}", f"https://{HOST}:{a.ports['https']}", "test password", str(tmp), simulated.USER, simulated.PASSWORD], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    processes.append(p)
    for line in p.stdout:
        line = line.rstrip() + "\n"
        if line.startswith("CAMERA"):
            url = f"rtsp://127.0.0.1:{a.ports['rtsp']}/live/gate?key=gatekey"

            def keep_sending():  # like a camera: connects again after a restart of the relay
                while p.poll() is None and a.process.poll() is None:
                    camera(url, "h264", "alaw", "-f", "rtsp", "-rtsp_transport", "tcp").wait()
                    time.sleep(0.5)
            threading.Thread(target=keep_sending, daemon=True).start()
        elif line.startswith("REPORT"):
            yard.report("RuleEngine/CellMotionDetector/Motion", {"IsMotion": "true"})
        elif line.startswith("CONTROLLED"):
            moves = [m[1:] for m in yard.moves]
            check([m[0] for m in moves] == ["ContinuousMove", "ContinuousMove", "Stop", "ContinuousMove", "Stop", "GotoPreset"] and moves[0][1] == [0.5, 0.0, 0.0] and moves[3][1] == [0.0, 0.0, 0.5], f"the camera was moved: {moves}")
            length, share, pause = speaker.tone()
            check(1.6 < length < 3 and share > 0.9 and pause < 0.25 and speaker.ended == 1, f"the camera has heard {length:.1f} s from the microphone, {share * 100:.0f} % of it the tone, longest pause {pause * 1000:.0f} ms")
        elif line.startswith("FAIL"):
            check(False, line[6:].strip())
        else:
            print(line, end="", flush=True)
    check(p.wait() == 0, "the test of the interface ends normally")
    text = first.communicate(timeout=60)[0]
    print("".join(l + "\n" for l in text.splitlines() if not l.startswith("FAIL")), end="")
    for line in text.splitlines():
        if line.startswith("FAIL"):
            check(False, line[6:])
    check(first.returncode == 0, "first start")
    check(a.process.wait(timeout=10) == 0, "the relay was stopped by the interface")
    listed.join()


def ui_sources(test, env):
    """Another window at the same time"""
    ndi = tmp / "ndi"
    ndi.mkdir()
    relay = Relay("listed", env={"CAMERA_RELAYER_TEST_DEVICE": "1", "CAMERA_RELAYER_NDI": str(Path(program).with_name("fake_ndi" + (".dll" if os.name == "nt" else ".so"))), "FAKE_NDI_DIR": str(ndi)}, gb28181={"media_port": udp_block(40)})
    city = gb.Platform("11000000002000000001", "city secret")
    p = subprocess.Popen([test, "--sources", f"http://127.0.0.1:{relay.ports['http']}", "test password", str(tmp)], env=dict(env, PLATFORM_PORT=str(city.port)), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    processes.append(p)
    for line in p.stdout:
        line = line.rstrip()
        if line.startswith("REGISTER"):
            password = relay.api("GET", "/api/settings")["gb28181"]["password"]
            recorder = gb.Camera("34020000001180000300", ("34020000002000000001", relay.ports["sip"]), password, elementary("h264"), channels={"34020000001320000301": "大门 Gate", "34020000001320000302": "Yard"})
            recorder.register()
        elif line.startswith("FAIL"):
            check(False, line[6:].strip())
        else:
            print(line, flush=True)
    check(p.wait() == 0, "the window for listed sources ends normally")
    check([d for d in city.devices] == ["34020000001180000009"], "the platform knows the relay")


started = time.time()
try:
    {"chain": chain, "players": players, "inputs": inputs, "cameras": cameras, "webrtc": webrtc, "control": control, "vms": vms, "gb28181": gb28181, "platforms": platforms, "local": local, "ui": ui}[group]()
except Exception as e:
    import traceback
    traceback.print_exc()
    failures.append(str(e))
finally:
    for p in processes:
        if p.args[0] == program and p.poll() not in (None, 0) and failures:
            print(f"a relay ended with code {p.returncode & 0xFFFFFFFF:#x}")
            for crash in tmp.glob("*/crash.txt"):
                print(crash.read_text())
        if p.poll() is None:
            p.kill()
            p.wait()
    if failures or "--keep" in sys.argv:
        print(f"files: {tmp}")
    else:
        shutil.rmtree(tmp, ignore_errors=True)
print(f"{group}: {len(failures)} failures" if failures else f"{group}: all passed", f"in {time.time() - started:.0f} s")
sys.exit(1 if failures else 0)
