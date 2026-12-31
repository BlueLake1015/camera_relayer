"""A camera (or recorder) and a platform of GB/T 28181 for the tests. They share no code with the
relay: SIP, program stream and all messages are written again here."""
import hashlib, queue, random, re, socket, struct, subprocess, threading, time, zlib

import cameras as simulated

TYPE = "Application/MANSCDP+xml"


def message(first, headers, body=b""):
    return ("\r\n".join([first, *(f"{n}: {v}" for n, v in headers), f"Content-Length: {len(body)}"]) + "\r\n\r\n").encode() + body


class Message:
    def __init__(self, data):
        head, self.body = data.split(b"\r\n\r\n", 1)
        self.first, *lines = head.decode().split("\r\n")
        self.headers = [tuple(x.strip() for x in l.split(":", 1)) for l in lines]
        self.status = int(self.first.split()[1]) if self.first.startswith("SIP/2.0") else 0
        self.method = "" if self.status else self.first.split()[0]

    def __getitem__(self, name):
        return next((v for n, v in self.headers if n.lower() == name.lower()), "")

    def user(self, name):
        return re.search(r"sip:([^@>;]+)", self[name] if name != "uri" else self.first.split()[1])[1]

    def text(self):
        return self.body.decode("gb18030")

    def xml(self, tag):
        found = re.search(rf"<{tag}>(.*?)</{tag}>", self.text(), re.S)
        return found[1].strip() if found else ""

    def sdp(self, key):
        return next((l[len(key):].strip() for l in self.body.decode().split("\r\n") if l.startswith(key)), "")


class Endpoint:
    """SIP over UDP or TCP. `accepts`: listens for TCP connections as well."""

    def __init__(self, id, port=0, accepts=False):
        self.id, self.domain = id, id[:10]
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", port))
        self.port = self.udp.getsockname()[1]
        self.waiting, self.closed, self.log = {}, False, []
        self.requests = queue.Queue()
        threading.Thread(target=self.read_udp, daemon=True).start()
        threading.Thread(target=self.work, daemon=True).start()
        if accepts:
            self.server = socket.socket()
            self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server.bind(("127.0.0.1", self.port))
            self.server.listen()
            threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            c, _ = self.server.accept()
            threading.Thread(target=self.read_tcp, args=(c,), daemon=True).start()

    def read_udp(self):
        while not self.closed:
            try:
                data, address = self.udp.recvfrom(65536)
            except OSError:
                continue
            self.received(data, address)

    def read_tcp(self, c):
        buf = b""
        while True:
            try:
                data = c.recv(65536)
            except OSError:
                return
            if not data:
                return
            buf += data
            while b"\r\n\r\n" in buf:
                head = buf.index(b"\r\n\r\n") + 4
                size = head + int(re.search(rb"content-length: *(\d+)", buf[:head], re.I)[1])
                if len(buf) < size:
                    break
                self.received(buf[:size], c)
                buf = buf[size:]

    def received(self, data, to):
        m = Message(data)
        if m.status:
            q = self.waiting.get(re.search(r"branch=([^;]+)", m["Via"])[1])
            if q and m.status >= 200:
                q.put(m)
        else:
            self.requests.put((m, to))

    def work(self):
        while not self.closed:
            m, to = self.requests.get()
            self.log.append(m)
            answer = self.request(m, to)
            if answer:
                self.answer(m, to, *answer)

    def send(self, data, to):
        if isinstance(to, tuple):
            self.udp.sendto(data, to)
        else:
            to.sendall(data)

    def answer(self, m, to, status, headers=(), body=b""):
        tag = "" if "tag=" in m["To"] else ";tag=" + m["Call-ID"][:8]
        copied = [(n, v + (tag if n.lower() == "to" else "")) for n, v in m.headers if n.lower() in ("via", "from", "to", "call-id", "cseq")]
        self.send(message(f"SIP/2.0 {status} X", [*copied, *headers], body), to)

    def ask(self, method, to, target, sender=None, receiver=None, headers=(), body=b"", call=None, number=1, wait=6):
        """Sends a request and returns the final answer."""
        branch = "z9hG4bK" + str(random.random())[2:]
        udp = isinstance(to, tuple)
        sender, receiver = sender or f"<sip:{self.id}@{self.domain}>;tag={branch[-6:]}", receiver or f"<sip:{target}@{self.domain}>"
        data = message(f"{method} sip:{target}@{self.domain} SIP/2.0", [("Via", f"SIP/2.0/{'UDP' if udp else 'TCP'} 127.0.0.1:{self.port};rport;branch={branch}"), ("From", sender), ("To", receiver),
                                                                       ("Call-ID", call or branch), ("CSeq", f"{number} {method}"), ("Max-Forwards", "70"), ("Contact", f"<sip:{self.id}@127.0.0.1:{self.port}>"), *headers], body)
        q = self.waiting[branch] = queue.Queue()
        end = time.time() + wait
        while time.time() < end:
            self.send(data, to)
            if method == "ACK":
                return None
            try:
                return q.get(timeout=0.5 if udp else wait)
            except queue.Empty:
                pass

    def tell(self, to, target, xml):
        return self.ask("MESSAGE", to, target, headers=[("Content-Type", TYPE)], body=xml.encode("gb18030"))


def digest(user, realm, password, method, uri, nonce, algorithm="md5"):
    h = lambda s: hashlib.new(algorithm.lower().replace("-", ""), s.encode()).hexdigest()
    return h(f"{h(f'{user}:{realm}:{password}')}:{nonce}:{h(f'{method}:{uri}')}")


def xml(kind, command, number, id, inner=""):
    return f'<?xml version="1.0" encoding="GB2312"?>\r\n<{kind}>\r\n<CmdType>{command}</CmdType>\r\n<SN>{number}</SN>\r\n<DeviceID>{id}</DeviceID>\r\n{inner}</{kind}>\r\n'


# ---------------------------------------------------------------- program stream

def stamp(mark, t):
    v = mark << 36 | (t >> 30 & 7) << 33 | 1 << 32 | (t >> 15 & 0x7FFF) << 17 | 1 << 16 | (t & 0x7FFF) << 1 | 1
    return v.to_bytes(5, "big")


def crc(data):
    # The CRC of MPEG is that of zlib with all bits the other way round.
    flip = bytes(int(f"{b:08b}"[::-1], 2) for b in data)
    return int(f"{zlib.crc32(flip) ^ 0xFFFFFFFF:032b}"[::-1], 2)


def pack(clock, parts, types=None):
    """`parts`: (stream id, time, data). `types`: {stream id: codec} for the map."""
    v = 1 << 46 | (clock >> 30 & 7) << 43 | 1 << 42 | (clock >> 15 & 0x7FFF) << 27 | 1 << 26 | (clock & 0x7FFF) << 11 | 1 << 10 | 1
    out = b"\0\0\1\xba" + v.to_bytes(6, "big") + (25000 << 2 | 3).to_bytes(3, "big") + b"\xf8"
    if types:
        table = b"".join(bytes([codec, id, 0, 0]) for id, codec in types.items())
        psm = b"\0\0\1\xbc" + struct.pack(">HBBHH", 10 + len(table), 0xE1, 0xFF, 0, len(table)) + table
        out += psm + struct.pack(">I", crc(psm))
    for id, t, data in parts:
        first = True
        while data or first:
            piece, data = data[:60000], data[60000:]
            head = bytes([0x80, 0x80 if first else 0, 5 if first else 0]) + (stamp(2, t) if first else b"")
            out += b"\0\0\1" + bytes([id]) + struct.pack(">H", len(head) + len(piece)) + head + piece
            first = False
    return out


def unpack(data):
    """Reads a program stream strictly. [(stream id, time, data)] and the map; raises ValueError."""
    out, types, at = [], {}, 0
    while at < len(data):
        if data[at:at + 3] != b"\0\0\1":
            raise ValueError(f"no start code at {at} of {len(data)}: {data[at:at + 8].hex()}")
        id = data[at + 3]
        if id == 0xBA:
            if data[at + 4] >> 6 != 1 or not data[at + 4] & 4 or data[at + 12] & 3 != 3:
                raise ValueError("pack header")
            at += 14 + (data[at + 13] & 7)
            continue
        size = int.from_bytes(data[at + 4:at + 6], "big")
        body = data[at + 6:at + 6 + size]
        if len(body) < size:
            break  # the rest was not received
        if id == 0xBC:
            if crc(data[at:at + 2 + size]) != int.from_bytes(body[-4:], "big"):
                raise ValueError("CRC of the map")
            types = {body[i + 1]: body[i] for i in range(6, size - 4, 4)}
        elif id & 0xE0 in (0xC0, 0xE0) and id != 0xFF:
            head, t = body[2], None
            if body[1] & 0x80:
                b = body[3:8]
                t = (b[0] >> 1 & 7) << 30 | b[1] << 22 | b[2] >> 1 << 15 | b[3] << 7 | b[4] >> 1
            out.append((id, t, body[3 + head:]))
        elif id != 0xBB:
            raise ValueError(f"unknown part {id:#x}")
        at += 6 + size
    return out, types


class Video:
    """Pictures of a running FFmpeg for everybody who listens: (is keyframe, access unit)"""

    def __init__(self, process, codec):
        self.codec, self.listeners, self.process = codec, [], process
        self.mark = b"\0\0\0\1\x09" if codec == "h264" else b"\0\0\0\1\x46\1"
        self.sets = b"\0\0\0\1\x67" if codec == "h264" else b"\0\0\0\1\x40\1"
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        buf = b""
        while data := self.process.stdout.read1(65536):
            buf += data
            while (end := buf.find(self.mark, 6)) > 0:
                unit, buf = buf[:end], buf[end:]
                for q in list(self.listeners):
                    q.put((self.sets in unit, unit))


# ---------------------------------------------------------------- a camera

class Camera(Endpoint):
    """Registers with the relay and does what it says. `channels`: {id: name} of a recorder.
    `simple`: only knows calls, and accepts them without a description, like the simulator of SRS."""

    def __init__(self, id, server, password, video, tcp=False, channels=None, sound=True, lose=0, shuffle=False, algorithm="MD5", simple=False):
        super().__init__(id)
        self.simple = simple
        self.server_id, self.password, self.video, self.sound, self.lose, self.shuffle = server[0], password, video, sound, lose, shuffle
        self.channels = channels or {id: "Camera " + id[-3:]}
        self.to = ("127.0.0.1", server[1])
        if tcp:
            self.to = socket.create_connection(self.to)
            threading.Thread(target=self.read_tcp, args=(self.to,), daemon=True).start()
        self.moves, self.presets, self.calls, self.heard, self.times, self.invites, self.subscribed = [], {1: "大门", 7: "Car park"}, {}, b"", [], [], []
        self.deaf = False  # does not fetch sound

    def register(self, expires=3600):
        call, sender = "register-" + self.id, f"<sip:{self.id}@{self.domain}>;tag=1"
        ask = lambda n, *more: self.ask("REGISTER", self.to, self.server_id, sender, f"<sip:{self.id}@{self.domain}>", [("Expires", expires), *more], call=call, number=n)
        a = ask(1)
        if a.status == 401:
            realm, nonce = (re.search(rf'{k}="([^"]*)"', a["WWW-Authenticate"])[1] for k in ("realm", "nonce"))
            uri = f"sip:{self.server_id}@{self.domain}"
            a = ask(2, ("Authorization", f'Digest username="{self.id}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{digest(self.id, realm, self.password, "REGISTER", uri, nonce)}", algorithm=MD5'))
        return a

    def keepalive(self):
        return self.tell(self.to, self.server_id, xml("Notify", "Keepalive", 1, self.id, "<Status>OK</Status>\r\n"))

    def alarm(self, channel, method, type, text=""):
        return self.tell(self.to, self.server_id, xml("Notify", "Alarm", 5, channel, f"<AlarmPriority>1</AlarmPriority><AlarmMethod>{method}</AlarmMethod><AlarmTime>2026-01-01T00:00:00</AlarmTime><AlarmDescription>{text}</AlarmDescription><Info><AlarmType>{type}</AlarmType></Info>"))

    def request(self, m, to):
        if m.method == "INVITE":
            self.invites.append(m)
            threading.Thread(target=self.play, args=(m, to), daemon=True).start()
            return None
        if m.method == "ACK":
            self.calls[m["Call-ID"]]["ack"].set()
            return None
        if m.method == "BYE":
            if call := self.calls.pop(m["Call-ID"], None):
                call["stop"].set()
            return (200,)
        if self.simple:
            return None
        if m.method == "SUBSCRIBE":
            self.subscribed.append(m.xml("CmdType"))
            return (200,)
        command, number, id = m.xml("CmdType"), m.xml("SN"), m.xml("DeviceID")
        later = lambda *texts: threading.Thread(target=lambda: [self.tell(self.to, self.server_id, t) for t in texts], daemon=True).start()
        if command == "Catalog":
            items = [f"<Item>\r\n<DeviceID>{c}</DeviceID>\r\n<Name>{n}</Name>\r\n<Manufacturer>Test</Manufacturer>\r\n<Status>ON</Status>\r\n<Info>\r\n<PTZType>{1 if i == 0 else 3}</PTZType>\r\n</Info>\r\n</Item>\r\n" for i, (c, n) in enumerate(self.channels.items())]
            later(*(xml("Response", "Catalog", number, self.id, f'<SumNum>{len(items)}</SumNum>\r\n<DeviceList Num="1">\r\n{i}</DeviceList>\r\n') for i in items))
        elif command == "DeviceInfo":
            later(xml("Response", "DeviceInfo", number, self.id, "<DeviceName>设备</DeviceName>\r\n<Result>OK</Result>\r\n<Manufacturer>Test</Manufacturer>\r\n<Model>M1</Model>\r\n"))
        elif command == "PresetQuery":
            items = "".join(f"<Item>\r\n<PresetID>{n}</PresetID>\r\n<PresetName>{name}</PresetName>\r\n</Item>\r\n" for n, name in self.presets.items())
            later(xml("Response", "PresetQuery", number, id, f'<PresetList Num="{len(self.presets)}">\r\n{items}</PresetList>\r\n'))
        elif command == "DeviceControl" and m.xml("PTZCmd"):
            code = bytes.fromhex(m.xml("PTZCmd"))
            assert len(code) == 8 and sum(code[:7]) & 255 == code[7] and code[:2] == b"\xa5\x0f", code.hex()
            self.moves.append((time.monotonic(), id, *code[3:7]))
            if code[3] == 0x81:
                self.presets[code[5]] = f"Preset {code[5]}"
            elif code[3] == 0x83:
                self.presets.pop(code[5], None)
        elif command == "Broadcast":
            target = m.xml("TargetID")
            later(xml("Response", "Broadcast", number, target, "<Result>OK</Result>\r\n"))
            if not self.deaf:
                threading.Thread(target=self.listen, args=(target,), daemon=True).start()
        return (200,)

    def play(self, m, to):
        tcp, passive = "TCP" in m.sdp("m="), "a=setup:passive" in m.body.decode()
        host, port, ssrc = m.sdp("c=").split()[-1], int(m.sdp("m=").split()[1]), int(m.sdp("y="))
        channel, stop, ack = m.user("uri"), threading.Event(), threading.Event()
        self.calls[m["Call-ID"]] = {"stop": stop, "ack": ack, "message": m, "to": to}
        media = server = None
        if tcp and not passive:
            server = socket.create_server(("127.0.0.1", 0))
            own = server.getsockname()[1]
        else:
            media = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
            media.bind(("127.0.0.1", 0))
            own = media.getsockname()[1]
        # Behind a router a camera names an address that nobody can reach.
        sdp = f"v=0\r\no={channel} 0 0 IN IP4 192.0.2.9\r\ns=Play\r\nc=IN IP4 {'127.0.0.1' if server else '192.0.2.9'}\r\nt=0 0\r\nm=video {own} {'TCP/' if tcp else ''}RTP/AVP 96\r\na=rtpmap:96 PS/90000\r\na=sendonly\r\n" + (f"a=setup:{'active' if passive else 'passive'}\r\n" if tcp else "") + f"y={ssrc:010}\r\n"
        self.send(message("SIP/2.0 100 Trying", [(n, v) for n, v in m.headers if n.lower() in ("via", "from", "to", "call-id", "cseq")]), to)
        described = [("Contact", f"<sip:{channel}@192.0.2.9:5060>"), ("Content-Type", "application/sdp")], sdp.encode()
        self.answer(m, to, 200, *([[], b""] if self.simple else described))
        if not ack.wait(5):
            return
        if server:
            media = server.accept()[0]
        elif tcp:
            media.connect((host, port))
        frames, number, count, held = queue.Queue(), random.randrange(65536), 0, None
        self.video.listeners.append(frames)
        try:
            started = False
            while not stop.is_set():
                key, unit = frames.get(timeout=5)
                started |= key
                if not started:
                    continue
                t = 90000 + count * 3600
                parts = [(0xE0, t, unit)] + ([(0xC0, t, simulated.alaw_tone(0.04, at=count * 320))] if self.sound else [])
                data = pack(t, parts, {0xE0: 0x1B if self.video.codec == "h264" else 0x24, **({0xC0: 0x90} if self.sound else {})} if key else None)
                for at in range(0, len(data), 1300):
                    piece = data[at:at + 1300]
                    packet = struct.pack(">BBHII", 0x80, 96 | (0x80 if at + 1300 >= len(data) else 0), number & 65535, t & 0xFFFFFFFF, ssrc) + piece
                    number += 1
                    if tcp:
                        media.sendall(struct.pack(">H", len(packet)) + packet)
                    elif self.lose and number % self.lose == 0:
                        pass
                    elif self.shuffle and number % 7 == 0:
                        held = packet
                    else:
                        media.sendto(packet, (host, port))
                        if held:
                            media.sendto(held, (host, port))
                            held = None
                count += 1
        except (OSError, queue.Empty):
            pass
        self.video.listeners.remove(frames)
        media.close()

    def silence(self):
        for id in list(self.calls):
            self.calls.pop(id)["stop"].set()

    def hang_up(self):
        for id in list(self.calls):
            c = self.calls.pop(id)
            c["stop"].set()
            m = c["message"]
            self.ask("BYE", c["to"], self.server_id, m["To"] + ";tag=" + m["Call-ID"][:8], m["From"], call=id, number=2)

    def listen(self, channel):
        """Fetches the sound that the relay has for us."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.settimeout(3)
        sdp = f"v=0\r\no={channel} 0 0 IN IP4 127.0.0.1\r\ns=Play\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {s.getsockname()[1]} RTP/AVP 8\r\na=recvonly\r\na=rtpmap:8 PCMA/8000\r\ny=0100000042\r\nf=v/////a/1/8/1\r\n"
        call, sender = f"sound-{random.random()}", f"<sip:{channel}@{self.domain}>;tag=9"
        a = self.ask("INVITE", self.to, self.server_id, sender, headers=[("Subject", f"{self.server_id}:0100000042,{channel}:0"), ("Content-Type", "APPLICATION/SDP")], body=sdp.encode(), call=call)
        if a.status != 200:
            return
        self.ask("ACK", self.to, self.server_id, sender, a["To"], call=call)
        stop = threading.Event()
        self.calls[call] = {"stop": stop}
        while not stop.is_set():
            try:
                packet = s.recv(2048)
            except socket.timeout:
                break
            if packet[1] & 127 == 8 and int.from_bytes(packet[8:12], "big") == 100000042:
                self.heard += packet[12:]
                self.times.append(time.monotonic())


# ---------------------------------------------------------------- a platform

class Platform(Endpoint):
    """Relays register here."""

    def __init__(self, id, password, algorithm="MD5", port=0):
        super().__init__(id, port, True)
        self.password, self.algorithm = password, algorithm
        self.devices, self.failures, self.keepalives, self.alarms, self.answers, self.changes, self.speech, self.byes = {}, 0, 0, [], {}, [], [], []

    def request(self, m, to):
        device = m.user("From")
        if m.method == "REGISTER":
            a = m["Authorization"]
            uri = f"sip:{self.id}@{self.domain}"
            v = lambda k: re.search(rf'{k}="([^"]*)"', a)[1]
            if not a:
                return 401, [("WWW-Authenticate", f'Digest realm="{self.domain}", nonce="abc123", algorithm={self.algorithm}')]
            if v("response") != digest(v("username"), self.domain, self.password, "REGISTER", uri, "abc123", self.algorithm):
                self.failures += 1
                return (403,)
            if m["Expires"] == "0":
                self.devices.pop(device, None)
            else:
                self.devices[device] = to
            return 200, [("Expires", m["Expires"]), ("Contact", m["Contact"])]
        if m.method == "MESSAGE" or m.method == "NOTIFY":
            command, number = m.xml("CmdType"), m.xml("SN")
            if command == "Keepalive":
                self.keepalives += 1
            elif command == "Alarm":
                self.alarms.append((m.method, m.xml("DeviceID"), m.xml("AlarmMethod"), m.xml("AlarmType"), m.xml("AlarmDescription")))
            elif m.method == "NOTIFY":
                self.changes.append((m.xml("DeviceID"), re.findall(r"<Event>(\w+)</Event>", m.text())))
            else:
                self.answers.setdefault(number, []).append(m)
            return (200,)
        if m.method == "INVITE":  # wants to hear what we say
            self.speech.append((m, to))
            return None
        if m.method == "BYE":
            self.byes.append(m["Call-ID"])
        return (200,) if m.method != "ACK" else None

    def query(self, device, command, id=None, inner="", kind="Query", want=1, wait=6):
        """The answers to a question"""
        number = str(random.randrange(10 ** 6, 10 ** 7))
        self.tell(self.devices[device], device, xml(kind, command, number, id or device, inner))
        end = time.time() + wait
        while time.time() < end and len(self.answers.get(number, [])) < want:
            time.sleep(0.05)
        return self.answers.get(number, [])

    def play(self, device, channel, way, seconds, name="Play"):
        """Calls for the video: (status, bytes of the stream, sequence numbers without gaps)"""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if way == "udp" else socket.SOCK_STREAM)
        if way == "udp":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.bind(("127.0.0.1", 0))
        if way == "tcp":
            s.listen()
        s.settimeout(5)
        port, ssrc, call, sender = s.getsockname()[1], random.randrange(10 ** 8), f"call-{random.random()}", f"<sip:{self.id}@{self.domain}>;tag=5"
        sdp = f"v=0\r\no={self.id} 0 0 IN IP4 127.0.0.1\r\ns={name}\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=video {port} {'' if way == 'udp' else 'TCP/'}RTP/AVP 96 98\r\na=recvonly\r\na=rtpmap:96 PS/90000\r\na=rtpmap:98 H264/90000\r\n"
        sdp += "" if way == "udp" else f"a=setup:{'passive' if way == 'tcp' else 'active'}\r\na=connection:new\r\n"
        to = self.devices[device]
        a = self.ask("INVITE", to, channel, sender, headers=[("Subject", f"{channel}:{ssrc:010},{self.id}:0"), ("Content-Type", "APPLICATION/SDP")], body=(sdp + f"y={ssrc:010}\r\n").encode(), call=call)
        if a.status != 200:
            return a.status, b"", True
        self.ask("ACK", to, channel, sender, a["To"], call=call)
        remote = int(a.sdp("m=").split()[1])
        data, numbers, buf = b"", [], b""
        if way == "tcp":
            s = s.accept()[0]
        elif way == "tcp-active":
            s.connect(("127.0.0.1", remote))
        s.settimeout(5)
        end = time.time() + seconds
        while time.time() < end:
            if way == "udp":
                packet, address = s.recvfrom(65536)
                assert address[1] == remote, "comes from another port than announced"
                packets = [packet]
            else:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
                packets = []
                while len(buf) >= 2 and len(buf) >= 2 + (n := int.from_bytes(buf[:2], "big")):
                    packets.append(buf[2:2 + n])
                    buf = buf[2 + n:]
            for p in packets:
                assert p[0] == 0x80 and p[1] & 127 == 96 and int.from_bytes(p[8:12], "big") == ssrc, p[:12].hex()
                numbers.append(int.from_bytes(p[2:4], "big"))
                data += p[12:]
        self.playing = call
        self.ask("BYE", to, channel, sender, a["To"], call=call, number=2)
        s.close()
        return 200, data, all((b - a) & 65535 == 1 for a, b in zip(numbers, numbers[1:]))

    def say(self, device, channel, seconds):
        """Speaks through a camera: "OK" or "ERROR" """
        self.speech.clear()
        number = random.randrange(10 ** 6)
        self.tell(self.devices[device], device, f'<?xml version="1.0"?>\r\n<Notify>\r\n<CmdType>Broadcast</CmdType>\r\n<SN>{number}</SN>\r\n<SourceID>{self.id}</SourceID>\r\n<TargetID>{channel}</TargetID>\r\n</Notify>\r\n')
        end = time.time() + 6
        while time.time() < end and str(number) not in self.answers:
            time.sleep(0.05)
        result = self.answers[str(number)][0].xml("Result")
        if result != "OK":
            return result
        while time.time() < end and not self.speech:
            time.sleep(0.05)
        m, to = self.speech[0]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        ssrc = int(m.sdp("y="))
        self.answer(m, to, 200, [("Contact", f"<sip:{self.id}@127.0.0.1:{self.port}>"), ("Content-Type", "APPLICATION/SDP")],
                    f"v=0\r\no={self.id} 0 0 IN IP4 127.0.0.1\r\ns=Play\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {s.getsockname()[1]} RTP/AVP 8\r\na=sendonly\r\na=rtpmap:8 PCMA/8000\r\ny={ssrc:010}\r\n".encode())
        port = int(m.sdp("m=").split()[1])
        time.sleep(1)  # until the relay has reached the camera
        start = time.monotonic()
        for i in range(int(seconds * 50)):
            s.sendto(struct.pack(">BBHII", 0x80, 8, i, i * 160, ssrc) + simulated.alaw_tone(0.02, at=i * 160), ("127.0.0.1", port))
            time.sleep(max(0, start + (i + 1) / 50 - time.monotonic()))
        self.ask("BYE", to, channel, m["To"] + ";tag=" + m["Call-ID"][:8], m["From"], call=m["Call-ID"], number=2)
        return result
