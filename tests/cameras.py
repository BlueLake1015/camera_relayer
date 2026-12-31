"""Simulated cameras and networks for e2e.py: everything that the relay has to connect to, except for
what the relay itself can play. Standard library only. The pictures come from FFmpeg."""
import base64, hashlib, heapq, http.client, http.server, math, random, re, select, socket, socketserver, struct, threading, time, urllib.error, urllib.request

REALM, NONCE, USER, PASSWORD = "camera", "abcdef0123456789", "admin", "se:cret"


def digest_ok(header, method, algorithm):
    """HTTP and RTSP digest login (RFC 2617, RFC 7616)."""
    f = {k: a or b for k, a, b in re.findall(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', header or "")}
    if "response" not in f or not (header or "").startswith("Digest"):
        return False
    h = lambda s: getattr(hashlib, "sha256" if algorithm == "SHA-256" else "md5")(s.encode()).hexdigest()
    a1, a2 = h(f"{USER}:{REALM}:{PASSWORD}"), h(f"{method}:{f['uri']}")
    return f["response"] == h(f"{a1}:{NONCE}:{f['nc']}:{f['cnonce']}:{f['qop']}:{a2}" if f.get("qop") else f"{a1}:{NONCE}:{a2}")


def serve(target, bind="127.0.0.1"):
    """Runs target(connection) in a thread for every TCP connection. Returns the port."""
    listener = socket.create_server((bind, 0))

    def one(c):
        try:
            target(c)
        except OSError:
            pass
        finally:
            c.close()

    def loop():
        while True:
            try:
                c, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1]


def pipe(a, b):
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass


# ---------------------------------------------------------------- HTTP
def http_camera(live):
    """Endless streams, /live/<name>[/md5|/sha256|/basic], and files that FFmpeg puts here for HLS and
    DASH, which are also at /secret/<login>/... Returns the port.
    live: name -> (content type, function that starts FFmpeg with the stream on its output)"""
    files = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_PUT(self):
            data = b""
            if self.headers.get("Transfer-Encoding") == "chunked":
                while size := int(self.rfile.readline(), 16):
                    data += self.rfile.read(size)
                    self.rfile.readline()
                self.rfile.readline()
            else:
                data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            files[self.path] = data
            self.answer(201)

        def do_DELETE(self):
            files.pop(self.path, None)
            self.answer(204)

        def answer(self, status, body=b"", *headers):
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

        def do_GET(self):
            parts = self.path.strip("/").split("/")
            login = {"md5": "MD5", "sha256": "SHA-256", "basic": "basic"}.get(parts[1] if parts[0] == "secret" else parts[2] if len(parts) > 2 and parts[0] == "live" else "")
            sent = self.headers.get("Authorization") or ""
            if login and not (sent == "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode() if login == "basic" else digest_ok(sent, "GET", login)):
                return self.answer(401, b"", ("WWW-Authenticate", f'Basic realm="{REALM}"' if login == "basic" else f'Digest realm="{REALM}", nonce="{NONCE}", algorithm={login}, qop="auth"'))
            if parts[0] != "live":
                data = files.get("/" + "/".join(parts[2:]) if parts[0] == "secret" else self.path)
                return self.answer(404) if data is None else self.answer(200, data)
            kind, start = live[parts[1]]
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            p = start()
            try:
                while data := p.stdout.read1(65536):
                    self.wfile.write(data)
            except OSError:
                pass
            p.kill()

    class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

        def handle_error(self, *a):
            pass
    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


# ---------------------------------------------------------------- RTSP
def rtsp_with_digest(algorithm, behind):
    """A camera that asks for a digest login, in front of the RTSP server on port `behind`."""
    def talk(c):
        up = socket.create_connection(("127.0.0.1", behind))
        threading.Thread(target=pipe, args=(up, c), daemon=True).start()
        buf = b""
        while True:
            if buf[:1] == b"$" and len(buf) >= 4 and len(buf) >= 4 + int.from_bytes(buf[2:4], "big"):
                n = 4 + int.from_bytes(buf[2:4], "big")
                up.sendall(buf[:n])
                buf = buf[n:]
            elif buf[:1] != b"$" and b"\r\n\r\n" in buf:
                head, buf = buf.split(b"\r\n\r\n", 1)
                text = head.decode()
                method = text.split()[0]
                sent = re.search(r"^Authorization: (.*?)\r?$", text, re.M | re.I)
                if method != "OPTIONS" and not digest_ok(sent and sent[1], method, algorithm):
                    seq = re.search(r"CSeq: *(\d+)", text, re.I)[1]
                    c.sendall(f'RTSP/1.0 401 Unauthorized\r\nCSeq: {seq}\r\nWWW-Authenticate: Digest realm="{REALM}", nonce="{NONCE}", algorithm={algorithm}\r\n\r\n'.encode())
                else:
                    up.sendall(re.sub(r"\r\nAuthorization:[^\r]*", "", text).encode() + b"\r\n\r\n")
            else:
                data = c.recv(65536)
                if not data:
                    break
                buf += data
        up.close()
    return serve(talk)


class TalkingCamera:
    """An RTSP camera with digest login and a loudspeaker: ONVIF backchannel (Profile T). Pictures come
    from the RTSP server on port `behind`; everything that is spoken is kept in `heard`."""

    def __init__(self, behind):
        self.behind, self.heard, self.times, self.ended, self.speaking = behind, b"", [], 0, 0
        self.port = serve(self.talk)

    def talk(self, c):
        up, buf, track = None, b"", False
        while True:
            if buf[:1] == b"$" and len(buf) >= 4 and len(buf) >= 4 + int.from_bytes(buf[2:4], "big"):
                n = 4 + int.from_bytes(buf[2:4], "big")
                if up:
                    up.sendall(buf[:n])
                elif buf[1] == 0:
                    self.heard += buf[16:n]
                    self.times.append(time.monotonic())
                buf = buf[n:]
                continue
            if buf[:1] != b"$" and b"\r\n\r\n" in buf:
                head, buf = buf.split(b"\r\n\r\n", 1)
                text = head.decode()
                method, url = text.split()[:2]
                seq = re.search(r"CSeq: *(\d+)", text, re.I)[1]
                sent = re.search(r"^Authorization: (.*?)\r?$", text, re.M | re.I)
                if method != "OPTIONS" and not digest_ok(sent and sent[1], method, "MD5"):
                    c.sendall(f'RTSP/1.0 401 Unauthorized\r\nCSeq: {seq}\r\nWWW-Authenticate: Digest realm="{REALM}", nonce="{NONCE}", algorithm=MD5\r\n\r\n'.encode())
                    continue
                if up or (method == "DESCRIBE" and "backchannel" not in text) or (method != "DESCRIBE" and not track and method != "OPTIONS"):
                    if not up:  # somebody who wants to see something
                        up = socket.create_connection(("127.0.0.1", self.behind))
                        threading.Thread(target=pipe, args=(up, c), daemon=True).start()
                    up.sendall(re.sub(r"\r\nAuthorization:[^\r]*", "", text).encode() + b"\r\n\r\n")
                    continue
                more, body = "", ""
                if method == "DESCRIBE":
                    track = True
                    body = ("v=0\r\no=- 1 1 IN IP4 192.0.2.7\r\ns=Camera\r\nt=0 0\r\na=control:*\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:video\r\na=recvonly\r\n"
                            "m=audio 0 RTP/AVP 8\r\na=control:audio\r\na=recvonly\r\nm=audio 0 RTP/AVP 0 97\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:97 G726-32/8000\r\na=control:speaker\r\na=sendonly\r\n")
                    more = f"Content-Base: rtsp://192.0.2.7/live/\r\nContent-Type: application/sdp\r\nContent-Length: {len(body)}\r\n"
                elif method == "SETUP":
                    more = "Session: 77;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n" if url.endswith("/live/speaker") else ""
                elif method == "PLAY":
                    self.speaking += 1
                    more = "Session: 77\r\n"
                elif method == "TEARDOWN":
                    self.ended += 1
                c.sendall(f"RTSP/1.0 200 OK\r\nCSeq: {seq}\r\n{more}\r\n{body}".encode())
                continue
            data = c.recv(65536)
            if not data:
                break
            buf += data
        if up:
            up.close()

    def tone(self):
        """(seconds, share of 440 Hz in what was heard, longest pause between two packets)"""
        samples = [ulaw(b) for b in self.heard]
        if not samples:
            return 0, 0, 0
        power = sum(x * x for x in samples) / len(samples)
        # In pieces, because a pause changes the phase
        parts = [samples[i:i + 400] for i in range(0, len(samples) - 399, 400)]
        tone = sum(sum(abs(sum(x * f(2 * math.pi * 440 * i / 8000) for i, x in enumerate(p)) * 2 / 400) ** 2 for f in (math.cos, math.sin)) / 2 for p in parts) / max(1, len(parts))
        return len(samples) / 8000, tone / max(1e-9, power), max((b - a for a, b in zip(self.times, self.times[1:])), default=0)


def ulaw(b):
    b = ~b & 255
    v = (((b & 15) << 3) + 132 << (b >> 4 & 7)) - 132
    return -v if b & 128 else v


def alaw(b):
    b ^= 0x55
    e, m = b >> 4 & 7, b & 15
    v = (m << 4) + 8 if e == 0 else (m << 4) + 264 << (e - 1)
    return v if b & 128 else -v


def alaw_tone(seconds, frequency=440, at=0):
    """G.711 A-law with 8 kHz"""
    out = bytearray()
    for i in range(int(seconds * 8000)):
        v = int(8000 * math.sin(2 * math.pi * frequency * (i + at) / 8000)) >> 3
        sign = 0x80 if v >= 0 else 0
        v = v if v >= 0 else -v - 1
        e = max(0, v.bit_length() - 5) if v > 31 else 0
        out.append((sign | e << 4 | (v >> (e if e else 1) & 15)) ^ 0x55)
    return bytes(out)


def rtsp_over_http(behind):
    """RTSP in a pair of HTTP requests (QuickTime tunnel): GET for answers and pictures, POST with
    Base64 for requests."""
    sessions, lock = {}, threading.Lock()

    def talk(c):
        buf = b""
        while b"\r\n\r\n" not in buf:
            data = c.recv(65536)
            if not data:
                return
            buf += data
        head, buf = buf.split(b"\r\n\r\n", 1)
        cookie = re.search(rb"x-sessioncookie: *(\S+)", head, re.I)[1]
        with lock:
            up = sessions.setdefault(cookie, None) or socket.create_connection(("127.0.0.1", behind))
            sessions[cookie] = up
        if head.startswith(b"GET"):
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/x-rtsp-tunnelled\r\n\r\n")
            return pipe(up, c)
        while True:
            buf = bytes(b for b in buf if b not in b"\r\n")
            whole = len(buf) // 4 * 4
            for i in range(0, whole, 4):  # every request is padded for itself
                up.sendall(base64.b64decode(buf[i:i + 4]))
            buf = buf[whole:]
            data = c.recv(65536)
            if not data:
                return
            buf += data
    return serve(talk)


def rtsp_multicast(sdp, group, port, start):
    """A camera that sends its pictures to a multicast group. start(): begins sending."""
    running = []

    def talk(c):
        buf = b""
        while True:
            while b"\r\n\r\n" not in buf:
                data = c.recv(65536)
                if not data:
                    return
                buf += data
            head, buf = buf.split(b"\r\n\r\n", 1)
            text = head.decode()
            method = text.split()[0]
            answer, body = [f"CSeq: {re.search(r'CSeq: *(.+)', text, re.I)[1].strip()}", "Session: 1234;timeout=60"], ""
            status = "200 OK"
            if method == "OPTIONS":
                answer.append("Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN")
            elif method == "DESCRIBE":
                body = sdp
                answer += ["Content-Type: application/sdp", f"Content-Length: {len(body)}"]
            elif method == "SETUP":
                if "multicast" in text:
                    answer.append(f"Transport: RTP/AVP;multicast;destination={group};port={port}-{port + 1};ttl=1")
                else:
                    status = "461 Unsupported Transport"
            elif method == "PLAY" and not running:
                running.append(start())
            c.sendall("\r\n".join([f"RTSP/1.0 {status}", *answer, "", body]).encode())
    return serve(talk)


# ---------------------------------------------------------------- ONVIF
SOAP = '<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body>{}</s:Body></s:Envelope>'


class OnvifCamera:
    """Answers discovery on the loopback interface and the calls that lead to a stream address.
    `media2`: also has the newer media service, the only one that knows H.265.
    It can be moved (`moves` has the commands), and reports events with report()."""

    def __init__(self, name, uri, media2, clock_offset=0):
        self.name, self.uri, self.media2, self.offset = name, uri, media2, clock_offset
        self.moves, self.presets, self.subscription, self.pulls, self.renewals = [], {"1": "Gate", "2": "Car park"}, 0, 0, 0
        self.messages, self.news = [], threading.Condition()
        self.port = serve(self.http)
        self.url = f"http://127.0.0.1:{self.port}/onvif/device_service"
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind(("", 3702))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4s", socket.inet_aton("239.255.255.250"), socket.inet_aton("127.0.0.1")))
        threading.Thread(target=self.discovery, args=(s,), daemon=True).start()

    def discovery(self, s):
        while True:
            data, sender = s.recvfrom(65536)
            if b"Probe" not in data or sender[0] != "127.0.0.1":
                continue
            s.sendto(SOAP.format(f"""<d:ProbeMatches xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><d:ProbeMatch>
                <a:EndpointReference><a:Address>urn:uuid:{self.name}</a:Address></a:EndpointReference><d:Types>dn:NetworkVideoTransmitter</d:Types>
                <d:Scopes>onvif://www.onvif.org/name/{self.name}%20Cam onvif://www.onvif.org/hardware/M1 onvif://www.onvif.org/location/Yard</d:Scopes>
                <d:XAddrs>{self.url}</d:XAddrs></d:ProbeMatch></d:ProbeMatches>""").encode(), sender)

    def allowed(self, body):
        import datetime
        f = {k: re.search(rf"<(?:\w+:)?{k}(?:\s[^>]*)?>([^<]*)<", body) for k in ("Username", "Password", "Nonce", "Created")}
        if not all(f.values()):
            return False
        made = datetime.datetime.strptime(f["Created"][1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=self.offset)
        want = base64.b64encode(hashlib.sha1(base64.b64decode(f["Nonce"][1]) + f["Created"][1].encode() + PASSWORD.encode()).digest()).decode()
        return f["Username"][1] == USER and f["Password"][1] == want and abs((now - made).total_seconds()) < 10

    def http(self, c):
        buf = b""
        while True:
            while b"\r\n\r\n" not in buf:
                data = c.recv(65536)
                if not data:
                    return
                buf += data
            head, buf = buf.split(b"\r\n\r\n", 1)
            n = int(re.search(rb"Content-Length: *(\d+)", head, re.I)[1])
            while len(buf) < n:
                buf += c.recv(65536)
            body, buf = buf[:n].decode(), buf[n:]
            status, answer = self.call(body)
            answer = SOAP.format(answer).encode()
            c.sendall(f"HTTP/1.1 {status}\r\nContent-Type: application/soap+xml\r\nContent-Length: {len(answer)}\r\n\r\n".encode() + answer)

    def call(self, body):
        import datetime
        action = re.search(r"Body[^>]*>\s*<(\w+:)?(\w+)", body)[2]
        new = "ver20/media" in re.search(r"Body[^>]*>(.*)</", body, re.S)[1]
        if action == "GetSystemDateAndTime":
            t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=self.offset)
            return "200 OK", f"""<GetSystemDateAndTimeResponse><SystemDateAndTime><tt:UTCDateTime><tt:Time><tt:Hour>{t.hour}</tt:Hour><tt:Minute>{t.minute}</tt:Minute>
                <tt:Second>{t.second}</tt:Second></tt:Time><tt:Date><tt:Year>{t.year}</tt:Year><tt:Month>{t.month}</tt:Month><tt:Day>{t.day}</tt:Day></tt:Date></tt:UTCDateTime></SystemDateAndTime></GetSystemDateAndTimeResponse>"""
        if not self.allowed(body):
            return "400 Bad Request", """<s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>ter:NotAuthorized</s:Value></s:Subcode></s:Code><s:Reason><s:Text>Sender not authorized</s:Text></s:Reason></s:Fault>"""
        # Like a camera behind a router: it only knows its inner address.
        inner = "http://192.0.2.7/onvif/"
        if action == "GetDeviceInformation":
            return "200 OK", f"<GetDeviceInformationResponse><Manufacturer>Example</Manufacturer><Model>{self.name}</Model><FirmwareVersion>1.2</FirmwareVersion><SerialNumber>42</SerialNumber></GetDeviceInformationResponse>"
        if action == "GetServices":
            more = f"<Service><Namespace>http://www.onvif.org/ver20/media/wsdl</Namespace><XAddr>{inner}media2</XAddr></Service>" if self.media2 else ""
            more += "".join(f"<Service><Namespace>http://www.onvif.org/{n}/wsdl</Namespace><XAddr>{inner}{n[6:]}</XAddr></Service>" for n in ("ver20/ptz", "ver10/events"))
            return "200 OK", f"<GetServicesResponse><Service><Namespace>http://www.onvif.org/ver10/media/wsdl</Namespace><XAddr>{inner}media</XAddr></Service>{more}</GetServicesResponse>"
        size = "<tt:Resolution><tt:Width>{}</tt:Width><tt:Height>{}</tt:Height></tt:Resolution>"
        if action == "GetProfiles" and new:
            return "200 OK", f"""<GetProfilesResponse><Profiles token="main"><Name>Main</Name><Configurations><VideoEncoder token="v"><tt:Encoding>H265</tt:Encoding>{size.format(3840, 2160)}
                <tt:RateControl><tt:FrameRateLimit>25</tt:FrameRateLimit><tt:BitrateLimit>6000</tt:BitrateLimit></tt:RateControl></VideoEncoder><AudioEncoder token="a"><tt:Encoding>MP4A-LATM</tt:Encoding></AudioEncoder><PTZ token="p"><tt:NodeToken>node</tt:NodeToken></PTZ></Configurations></Profiles></GetProfilesResponse>"""
        if action == "GetProfiles":
            one = """<Profiles token="{0}"><tt:Name>{0}</tt:Name><tt:VideoEncoderConfiguration token="v"><tt:Encoding>H264</tt:Encoding>{1}<tt:RateControl><tt:FrameRateLimit>25</tt:FrameRateLimit></tt:RateControl></tt:VideoEncoderConfiguration><tt:PTZConfiguration token="p"><tt:NodeToken>node</tt:NodeToken></tt:PTZConfiguration></Profiles>"""
            return "200 OK", "<GetProfilesResponse>" + one.format("high", size.format(1920, 1080)) + one.format("low", size.format(640, 360)) + "</GetProfilesResponse>"
        if action == "GetStreamUri":
            return "200 OK", f"<GetStreamUriResponse><Uri>{self.uri}</Uri></GetStreamUriResponse>" if new else f"<GetStreamUriResponse><MediaUri><tt:Uri>{self.uri}</tt:Uri></MediaUri></GetStreamUriResponse>"
        text = lambda name: (re.search(rf"<(?:\w+:)?{name}(?:\s[^>]*)?>([^<]*)<", body) or ["", ""])[1]
        fault = lambda t: ("500 Internal Server Error", f"<s:Fault><s:Reason><s:Text>{t}</s:Text></s:Reason></s:Fault>")
        if action == "GetNode":
            return "200 OK", """<GetNodeResponse><PTZNode token="node"><tt:SupportedPTZSpaces><tt:ContinuousPanTiltVelocitySpace/><tt:ContinuousZoomVelocitySpace/></tt:SupportedPTZSpaces>
                <tt:MaximumNumberOfPresets>8</tt:MaximumNumberOfPresets><tt:HomeSupported>true</tt:HomeSupported></PTZNode></GetNodeResponse>"""
        if action == "GetPresets":
            return "200 OK", "<GetPresetsResponse>" + "".join(f'<Preset token="{t}"><tt:Name>{n}</tt:Name></Preset>' for t, n in self.presets.items()) + "</GetPresetsResponse>"
        if action in ("ContinuousMove", "Stop", "GotoHomePosition", "GotoPreset", "RemovePreset", "SetPreset"):
            if text("ProfileToken") not in ("high", "low", "main"):
                return fault("No such profile")
            preset = text("PresetToken")
            if preset and preset not in self.presets:
                return fault("The requested preset token does not exist")
            speeds = [float(v) for v in re.findall(r'\b[xy]="([^"]+)"', body)]
            self.moves.append((time.monotonic(), action, speeds or preset or text("PresetName")))
            if action == "RemovePreset":
                del self.presets[preset]
            if action == "SetPreset":
                self.presets[preset or str(max(map(int, self.presets), default=0) + 1)] = text("PresetName")
            return "200 OK", f"<{action}Response/>"
        reference = '<dom0:SubscriptionId xmlns:dom0="http://camera.example/event">{}</dom0:SubscriptionId>'
        if action == "CreatePullPointSubscription":
            self.subscription += 1
            return "200 OK", f"""<CreatePullPointSubscriptionResponse><SubscriptionReference><wsa5:Address xmlns:wsa5="http://www.w3.org/2005/08/addressing">{inner}pull</wsa5:Address>
                <wsa5:ReferenceParameters xmlns:wsa5="http://www.w3.org/2005/08/addressing">{reference.format(self.subscription)}</wsa5:ReferenceParameters></SubscriptionReference></CreatePullPointSubscriptionResponse>"""
        if action in ("PullMessages", "Renew"):
            if reference.format(self.subscription) not in body or "wsa:Action" not in body:
                return fault("Unknown subscription")
            if action == "Renew":
                self.renewals += 1
                return "200 OK", "<RenewResponse/>"
            with self.news:
                self.pulls += 1
                self.news.wait_for(lambda: self.messages, 5)
                messages, self.messages = "".join(self.messages), []
            return "200 OK", f"<PullMessagesResponse>{messages}</PullMessagesResponse>"
        return "400 Bad Request", "<s:Fault><s:Reason><s:Text>Action not supported</s:Text></s:Reason></s:Fault>"

    def report(self, topic, data, source="", operation="Changed"):
        items = lambda d: "".join(f'<tt:SimpleItem Name="{k}" Value="{v}"/>' for k, v in d.items())
        with self.news:
            self.messages.append(f"""<wsnt:NotificationMessage xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"><wsnt:Topic Dialect="d" xmlns:tns1="http://www.onvif.org/ver10/topics">tns1:{topic}</wsnt:Topic>
                <wsnt:Message><tt:Message UtcTime="2026-12-30T00:00:00Z" PropertyOperation="{operation}"><tt:Source>{items(source or {"VideoSourceConfigurationToken": "1"})}</tt:Source><tt:Data>{items(data)}</tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage>""")
            self.news.notify_all()


class OnvifClient:
    """What a video management system does. Knows both kinds of login."""
    SPACES = {"device": "ver10/device", "media": "ver10/media", "media2": "ver20/media", "ptz": "ver20/ptz", "events": "ver10/events"}
    WSS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-"

    def __init__(self, port, password, camera="", source="127.0.0.1", minutes=0):
        self.port, self.password, self.source, self.minutes = port, password, source, minutes
        self.base = "/onvif/" + (f"camera/{camera}/" if camera else "")

    def security(self):
        import datetime, os
        nonce, made = os.urandom(16), (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=self.minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
        digest = base64.b64encode(hashlib.sha1(nonce + made.encode() + self.password.encode()).digest()).decode()
        return f"""<w:Security xmlns:w="{self.WSS}wssecurity-secext-1.0.xsd"><w:UsernameToken><w:Username>vms</w:Username><w:Password Type="{self.WSS}username-token-profile-1.0#PasswordDigest">{digest}</w:Password>
            <w:Nonce>{base64.b64encode(nonce).decode()}</w:Nonce><u:Created xmlns:u="{self.WSS}wssecurity-utility-1.0.xsd">{made}</u:Created></w:UsernameToken></w:Security>"""

    def message(self, service, action, content="", login=True, header=""):
        space = "http://docs.oasis-open.org/wsn/b-2" if action in ("Renew", "Unsubscribe") else f"http://www.onvif.org/{self.SPACES[service]}/wsdl"
        return f"""<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tt="http://www.onvif.org/ver10/schema" xmlns:tns1="http://www.onvif.org/ver10/topics"><s:Header>{self.security() if login else ""}{header}</s:Header>
            <s:Body><{action} xmlns="{space}">{content}</{action}></s:Body></s:Envelope>""".encode()

    def send(self, method, path, body=None, headers=None):
        """status, headers, answer"""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20, source_address=(self.source, 0))
        try:
            c.request(method, path, body, {"Content-Type": "application/soap+xml", **(headers or {})})
            r = c.getresponse()
            return r.status, r.headers, r.read()
        finally:
            c.close()

    def digest(self, method, path, body=None, password=None):
        """With the login of HTTP: asks, and answers the question of the server."""
        status, headers, _ = self.send(method, path, body)
        challenge = headers.get("WWW-Authenticate") or ""
        if status != 401 or not challenge.startswith("Digest"):
            return status, headers, f"no challenge: {challenge}".encode()
        realm, nonce = (re.search(f'{k}="([^"]*)"', challenge)[1] for k in ("realm", "nonce"))
        h = lambda s: hashlib.md5(s.encode()).hexdigest()
        r = h(f"{h(f'me:{realm}:{password or self.password}')}:{nonce}:00000001:abc:auth:{h(f'{method}:{path}')}")
        return self.send(method, path, body, {"Authorization": f'Digest username="me", realm="{realm}", nonce="{nonce}", uri="{path}", response="{r}", qop=auth, nc=00000001, cnonce="abc"'})

    def call(self, service, action, content="", path=None, login=True, header=""):
        """status, answer as text"""
        status, _, data = self.send("POST", path or f"{self.base}{service}_service", self.message(service, action, content, login, header))
        return status, data.decode()

    def subscribe(self, filter=""):
        status, answer = self.call("events", "CreatePullPointSubscription", f"<Filter>{filter}</Filter>" if filter else "")
        return re.search(r"Address>http://[^/]+([^<]+)<", answer)[1] if status == 200 else answer

    def pull(self, subscription, seconds=5):
        """[(topic, operation, {items})]"""
        status, answer = self.call("events", "PullMessages", f"<Timeout>PT{seconds}S</Timeout><MessageLimit>100</MessageLimit>", subscription)
        return [(re.search(r"tns1:([^<]*)<", m)[1], (re.search(r'PropertyOperation="(\w+)"', m) or ["", ""])[1], dict(re.findall(r'SimpleItem Name="([^"]*)" Value="([^"]*)"', m)))
                for m in re.findall(r"<wsnt:NotificationMessage>.*?</wsnt:NotificationMessage>", answer, re.S)] if status == 200 else answer


def speak_over_udp(port, path, password, seconds):
    """Speaks through a camera over RTSP with the sound in UDP packets, as ONVIF describes it: RTSP
    with a digest login, then G.711 to the port that the relay names. Returns the answers."""
    require, answers = "Require: www.onvif.org/ver20/backchannel", []
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        url, nonce, session = f"rtsp://127.0.0.1:{port}{path}", "", []

        def ask(method, at, *headers):
            lines = [f"{method} {at} RTSP/1.0", f"CSeq: {len(answers) + 1}", *headers, *session]
            if nonce:
                h = lambda t: hashlib.md5(t.encode()).hexdigest()
                r = h(f"{h(f'x:camera-relayer:{password}')}:{nonce}:{h(f'{method}:{at}')}")
                lines.append(f'Authorization: Digest username="x", realm="camera-relayer", nonce="{nonce}", uri="{at}", response="{r}"')
            s.sendall("\r\n".join([*lines, "", ""]).encode())
            text = b""
            while b"\r\n\r\n" not in text:
                text += s.recv(65536)
            head, body = text.split(b"\r\n\r\n", 1)
            length = re.search(rb"Content-Length: (\d+)", head)
            while length and len(body) < int(length[1]):
                body += s.recv(65536)
            answers.append(int(head.split()[1]))
            return head.decode() + "\r\n\r\n" + body.decode()
        nonce = re.search('nonce="([^"]+)"', ask("DESCRIBE", url, require))[1]
        sdp = ask("DESCRIBE", url, require)
        if answers[-1] != 200:
            return answers
        control = re.search(r"m=audio 0 RTP/AVP 0 8\r\na=control:(\S+).*a=sendonly", sdp, re.S)[1]
        setup = ask("SETUP", f"{url}/{control}", require, f"Transport: RTP/AVP;unicast;client_port={udp.getsockname()[1]}-{udp.getsockname()[1] + 1}")
        session.append("Session: " + re.search(r"Session: ([^;\r]+)", setup)[1])
        to = int(re.search(r"server_port=(\d+)", setup)[1])
        ask("PLAY", url, require)
        start = time.monotonic()
        for i in range(int(seconds * 50)):
            udp.sendto(struct.pack(">BBHII", 0x80, 8, i & 0xFFFF, i * 160, 7) + alaw_tone(0.02, at=i * 160), ("127.0.0.1", to))
            time.sleep(max(0, start + (i + 1) * 0.02 - time.monotonic()))
        ask("TEARDOWN", url, require)
    return answers


def search(types="dn:NetworkVideoTransmitter", scopes="", seconds=1.2):
    """WS-Discovery on this computer: {address of a device: scopes}"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("127.0.0.1"))
    s.sendto(f"""<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
        <e:Header><w:MessageID>uuid:question</w:MessageID><w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>
        <e:Body><d:Probe><d:Types>{types}</d:Types><d:Scopes>{scopes}</d:Scopes></d:Probe></e:Body></e:Envelope>""".encode(), ("239.255.255.250", 3702))
    found, end = {}, time.time() + seconds
    while (left := end - time.time()) > 0:
        s.settimeout(left)
        try:
            answer = s.recv(65536).decode()
        except OSError:
            break
        text = lambda name: (re.search(rf"<(?:\w+:)?{name}(?:\s[^>]*)?>([^<]*)<", answer) or ["", ""])[1]
        found[text("XAddrs").split(" ")[0]] = text("Scopes")
    s.close()
    return found


# ---------------------------------------------------------------- WebRTC
def browser_offer():
    """Shortened offer of a browser that wants to watch."""
    common = ["c=IN IP4 0.0.0.0", "a=rtcp:9 IN IP4 0.0.0.0", "a=ice-ufrag:abcd", "a=ice-pwd:abcdefghijklmnopqrstuvwx", "a=ice-options:trickle",
              "a=fingerprint:sha-256 " + ":".join(["AB"] * 32), "a=setup:actpass", "a=recvonly", "a=rtcp-mux"]
    return "\r\n".join(["v=0", "o=- 1 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0 1", "m=video 9 UDP/TLS/RTP/SAVPF 96 97 98 99", *common, "a=mid:0",
                        "a=rtpmap:96 VP8/90000", "a=rtpmap:97 rtx/90000", "a=fmtp:97 apt=96", "a=rtpmap:98 H264/90000", "a=rtcp-fb:98 nack", "a=rtcp-fb:98 transport-cc",
                        "a=fmtp:98 level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f", "a=rtpmap:99 H264/90000",
                        "a=fmtp:99 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
                        "m=audio 9 UDP/TLS/RTP/SAVPF 111 8", *common, "a=mid:1", "a=rtpmap:111 opus/48000/2", "a=fmtp:111 minptime=10;useinbandfec=1", "a=rtpmap:8 PCMA/8000", ""])


class BadNetwork:
    """Stands between a WHEP or WHIP client and the relay with the HTTP port `behind`. It passes the
    session descriptions on, but puts its own UDP port into the answer. Media packets are delayed,
    get out of order and are lost."""

    def __init__(self, behind, loss, delay, jitter):
        self.behind, self.loss, self.delay, self.jitter = behind, loss, delay, jitter
        self.dropped = self.passed = 0
        self.random = random.Random(1)
        self.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front.bind(("127.0.0.1", 0))
        self.target = None
        network = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def pass_on(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                headers = {k: v for k, v in self.headers.items() if k in ("Content-Type", "Authorization")}
                request = urllib.request.Request(f"http://127.0.0.1:{network.behind}{self.path}", body or None, headers, method=self.command)
                try:
                    with urllib.request.urlopen(request, timeout=10) as r:
                        status, answer, got = r.status, r.read(), r.headers
                except urllib.error.HTTPError as e:
                    status, answer, got = e.code, e.read(), e.headers
                if port := re.search(rb"127\.0\.0\.1 (\d+) typ host", answer):
                    network.target = ("127.0.0.1", int(port[1]))
                    answer = answer.replace(b" " + port[1] + b" typ", b" %d typ" % network.front.getsockname()[1])
                self.send_response(status)
                for k in ("Content-Type", "Location"):
                    if got.get(k):
                        self.send_header(k, got[k])
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)
            do_POST = do_DELETE = pass_on
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        behind, client_of, queue, n = {}, {}, [], 0  # one socket per client, so that answers find it
        while True:
            wait = max(0, min(0.05, queue[0][0] - time.monotonic())) if queue else 0.05
            for s in select.select([self.front, *behind.values()], [], [], wait)[0]:
                try:
                    data, sender = s.recvfrom(65536)
                except OSError:
                    continue
                if s is self.front:
                    if sender not in behind:
                        behind[sender] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        behind[sender].bind(("127.0.0.1", 0))
                        client_of[behind[sender]] = sender
                    out = (behind[sender], self.target)
                else:
                    out = (self.front, client_of[s])
                if self.random.random() < self.loss:
                    self.dropped += 1
                    continue
                self.passed += 1
                n += 1
                heapq.heappush(queue, (time.monotonic() + self.delay + self.random.random() * self.jitter, n, data, *out))
            while queue and queue[0][0] <= time.monotonic():
                _, _, data, s, to = heapq.heappop(queue)
                s.sendto(data, to)
