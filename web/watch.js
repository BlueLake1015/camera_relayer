// Live picture of one camera over WebRTC: watch.html#camera=<id>&token=<access token>
// The part behind # stays in the browser and does not get into log files.
//
// The keys of a WebRTC connection cannot be changed. When the relay has a new key, this page makes a
// second connection and shows it as soon as it has a picture, so that nothing is interrupted.
const wanted = new URLSearchParams(location.hash.slice(1));
const camera = wanted.get("camera") ?? "", token = wanted.get("token") ?? "";
const stage = document.getElementById("stage"), message = document.getElementById("message"), sound = document.getElementById("sound");
let current = null, timer = 0, delay = 1000;

class Connection {
  constructor() {
    this.pc = new RTCPeerConnection();
    this.video = document.createElement("video");
    this.video.autoplay = this.video.playsInline = true;
    this.video.muted = current ? current.video.muted : true; // browsers only start silently
    this.stream = new MediaStream();
    this.pc.ontrack = (e) => {
      this.stream.addTrack(e.track);
      this.video.srcObject = this.stream;
    };
    this.pc.addTransceiver("video", { direction: "recvonly" });
    this.pc.addTransceiver("audio", { direction: "recvonly" });
  }

  // Resolves when the first picture is there.
  async open() {
    await this.pc.setLocalDescription(await this.pc.createOffer());
    const r = await fetch(`/whep/${encodeURIComponent(camera)}`, {
      method: "POST", body: this.pc.localDescription.sdp,
      headers: { "Content-Type": "application/sdp", ...(token && { Authorization: `Bearer ${token}` }) },
    });
    if (!r.ok) {
      const error = new Error((await r.json().catch(() => ({}))).error ?? `HTTP status ${r.status}`);
      error.final = [400, 403, 404, 406].includes(r.status); // trying again does not help
      throw error;
    }
    this.session = r.headers.get("Location");
    this.renew = Number(r.headers.get("Relay-Renew")) || 0;
    await this.pc.setRemoteDescription({ type: "answer", sdp: await r.text() });
    stage.append(this.video);
    this.video.style.visibility = "hidden";
    await new Promise((done, fail) => {
      const end = setTimeout(() => fail(new Error("no picture arrives")), 20000);
      this.video.onloadeddata = () => { clearTimeout(end); done(); };
      this.pc.onconnectionstatechange = () => {
        if (["failed", "closed", "disconnected"].includes(this.pc.connectionState)) { clearTimeout(end); fail(new Error("connection lost")); }
      };
    });
  }

  close() {
    this.pc.onconnectionstatechange = null;
    this.pc.close();
    this.video.remove();
    if (this.session) fetch(this.session, { method: "DELETE", keepalive: true }).catch(() => {});
  }
}

async function connect() {
  clearTimeout(timer);
  const next = new Connection();
  try {
    await next.open();
  } catch (e) {
    next.close();
    if (!current) message.textContent = e.message[0].toUpperCase() + e.message.slice(1);
    if (e.final && !current) return;
    delay = Math.min(delay * 2, 15000);
    timer = setTimeout(connect, delay);
    return;
  }
  delay = 1000;
  message.textContent = "";
  next.video.style.visibility = "";
  next.video.muted = current ? current.video.muted : true;
  current?.close();
  current = next;
  sound.hidden = !next.video.muted || !next.stream.getAudioTracks().length;
  next.pc.onconnectionstatechange = () => {
    if (current !== next || !["failed", "closed", "disconnected"].includes(next.pc.connectionState)) return;
    current = null;
    next.close();
    message.textContent = "Connecting again …";
    connect();
  };
  if (next.renew) timer = setTimeout(connect, Math.min(next.renew * 1000 + 500, 2 ** 31 - 1));
}

sound.onclick = () => {
  if (current) current.video.muted = false;
  sound.hidden = true;
};
addEventListener("pagehide", () => current?.close());
addEventListener("hashchange", () => location.reload());
document.title = camera || "Camera";
if (camera) connect();
else message.textContent = "The address must end with #camera=… and the id of a camera.";
