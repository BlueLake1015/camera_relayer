"""End-to-end tests: e2e.py <camera-relayer> <sdk> <chain|players|inputs|ui> [--keep]

  chain    relay B takes the pictures of relay A over all six protocols, while A changes its
           encryption keys every 10 seconds and its signing key twice
  players  FFmpeg as a player that knows nothing about this program
  inputs   unencrypted sources in all protocols, access control, revocation, restart
  ui       the Qt interface, used like by a person. Its pictures are kept with --keep

The groups are independent and take less than a minute each; ctest runs them at the same time.
"""
import base64, json, os, shutil, socket, ssl, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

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
    for base in range(24000 + 2000 * ["chain", "players", "inputs", "ui"].index(group), 32000, n):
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
    def __init__(self, name, roots=""):
        self.name, self.dir = name, tmp / name
        self.dir.mkdir()
        self.ports = dict(zip(["http", "https", "rtsp", "rtsps", "rtmp", "rtmps", "srt"], tcp_ports(7)))
        (self.dir / "settings.json").write_text(json.dumps({"server": {
            "name": name, "public_host": "localhost", "bind": "127.0.0.1", "ports": self.ports, "trusted_roots": roots, "log_level": "debug"}}))
        subprocess.run([program, "--set-password", "--data", str(self.dir)], input=b"test password\n", check=True, env=ENV, stdout=subprocess.DEVNULL)
        self.log = open(tmp / f"{name}.log", "wb")
        self.start()

    def start(self):
        self.process = subprocess.Popen([program, "--data", str(self.dir), "--web", str(WEB)], stdout=self.log, stderr=self.log, env=ENV)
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

    def token(self, *cameras):
        return self.api("POST", "/api/tokens", {"name": "test", "cameras": list(cameras)})["secret"]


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
    codec = {"h264": ["-c:v", "libx264", "-preset", "ultrafast", "-tune", "zerolatency", "-g", "25", "-b:v", "800k"],
             "h264b": ["-c:v", "libx264", "-preset", "veryfast", "-bf", "2", "-g", "25", "-b:v", "800k"],
             "h265": ["-c:v", "libx265", "-preset", "ultrafast", "-x265-params", "log-level=error:keyint=25:min-keyint=25:bframes=0"],
             # RTP only transports JPEG with the standard Huffman tables.
             "mjpeg": ["-c:v", "mjpeg", "-huffman", "default", "-q:v", "6", "-pix_fmt", "yuvj420p"]}[video]
    sound = {"aac": ["-c:a", "aac", "-ar", "48000"], "alaw": ["-c:a", "pcm_alaw", "-ar", "8000", "-ac", "1"]}[audio]
    return ffmpeg("-re", "-f", "lavfi", "-i", "testsrc2=s=640x360:r=25", "-re", "-f", "lavfi", "-i", "sine=440:r=48000", "-pix_fmt", "yuv420p", *codec, *sound, *output, url)


def rtmp_camera(relay, id, video="h264b", s=""):
    camera(f"rtmp{s}://127.0.0.1:{relay.ports['rtmp' + s]}/live/{id}?key={id}key", video, "aac", *(["-ca_file", relay.rootfile] if s else []), "-f", "flv")


def rtsp_camera(relay, id, video, s=""):
    camera(f"rtsp{s}://127.0.0.1:{relay.ports['rtsp' + s]}/live/{id}?key={id}key", video, "alaw", *(["-ca_file", relay.rootfile] if s else []), "-f", "rtsp", "-rtsp_transport", "tcp")


def srt_camera(relay, id, video):
    camera(f"srt://127.0.0.1:{relay.ports['srt']}?mode=caller&passphrase=camera%20passphrase&pbkeylen=16&streamid=publish:live/{id}?key={id}key",
           video, "aac", "-f", "mpegts")


def push_input(id, **more):
    return {"type": "push", "publish_key": id + "key", **more}


FAST = {"encrypt": True, "rotate_seconds": 10, "sign": "relay"}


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


# ---------------------------------------------------------------- Qt interface
def ui():
    a = Relay("a")
    test = str(Path(program).with_name("relay_ui_test" + EXE))
    env = dict(ENV) if os.environ.get("DISPLAY") or os.name == "nt" else dict(ENV, QT_QPA_PLATFORM="offscreen")
    fresh = tmp / "fresh"
    fresh.mkdir()
    (fresh / "settings.json").write_text(json.dumps({"server": {"name": "fresh", "bind": "127.0.0.1", "ports": dict(zip(["http", "https", "rtsp", "rtsps", "rtmp", "rtmps", "srt"], tcp_ports(7)))}}))
    first = subprocess.Popen([test, "--first-start"], env=dict(env, CAMERA_RELAYER_DATA=str(fresh)), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    processes.append(first)
    p = subprocess.Popen([test, f"http://127.0.0.1:{a.ports['http']}", f"https://{HOST}:{a.ports['https']}", "test password", str(tmp)], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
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


started = time.time()
try:
    {"chain": chain, "players": players, "inputs": inputs, "ui": ui}[group]()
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
