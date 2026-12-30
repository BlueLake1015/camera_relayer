// Live picture of one camera over WebRTC, and its control: watch.html#camera=<id>&token=<access token>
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

// ---------------------------------------------------------------- control
// Only with an access token that allows it, or for a signed-in administrator.
const $ = (id) => document.getElementById(id);
const problem = $("problem"), speak = $("speak"), preset = $("preset");
const login = token ? { Authorization: `Bearer ${token}` } : {};

async function ask(path, options = {}) {
  const r = await fetch(path, { ...options, headers: { ...login, ...options.headers } });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(j.error ?? `HTTP status ${r.status}`), { status: r.status });
  return j;
}
const command = (c) => ask(`/control/${encodeURIComponent(camera)}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(c) });
const report = (e) => { problem.textContent = e ? e.message[0].toUpperCase() + e.message.slice(1) : ""; };

// State and events: every answer comes with the next event, or after some seconds without one.
async function follow() {
  let after = 0, wait = 0;
  for (;;) {
    const asked = Date.now(), before = after;
    try {
      const { allowed, control, speaker } = await ask(`/control/${encodeURIComponent(camera)}?after=${after}&wait=${wait}`);
      after = control.last_event;
      wait = 15;
      const ptz = allowed ? control.ptz : null, names = ptz?.presets ?? [];
      $("move").hidden = !ptz?.pan_tilt;
      $("zoom").hidden = !ptz?.zoom;
      $("positions").hidden = !names.length;
      if (JSON.stringify(names) !== preset.dataset.names) {
        preset.dataset.names = JSON.stringify(names);
        preset.replaceChildren(...names.map((p) => new Option(p.name, p.token)));
      }
      speak.hidden = !allowed || !control.talk || !navigator.mediaDevices;
      if (!voice) {
        speak.disabled = !!speaker;
        speak.textContent = speaker ? `${speaker.who} is speaking` : "Hold to speak";
      }
      $("reports").hidden = !control.active.length;
      $("reports").textContent = control.active.map((a) => a.text).join(", ");
      // With many receivers the relay answers at once instead of waiting.
      if (after === before && Date.now() - asked < 1000) await new Promise((r) => setTimeout(r, 2000));
    } catch (e) {
      if (e.status === 403 || e.status === 404) return;
      wait = 0;
      await new Promise((r) => setTimeout(r, 5000));
    }
  }
}

// Moves while a button is held. One request after the other, so that they arrive in order. The relay
// stops the camera if it does not hear from us for some seconds.
let wantedSpeed = null, sending = false, renew = 0;
async function steer(speed) {
  wantedSpeed = speed;
  clearInterval(renew);
  if (speed) renew = setInterval(() => steer(wantedSpeed), 1000);
  if (sending) return;
  sending = true;
  for (let sent; sent !== wantedSpeed;) {
    sent = wantedSpeed;
    await command(sent ? { action: "move", ...sent } : { action: "stop" }).then(() => report(null), report);
  }
  sending = false;
}
function hold(button, begin, end) {
  let held = false;
  const down = (e) => { if (!held && !button.disabled) { held = true; e.preventDefault(); button.focus(); button.classList.add("on"); begin(); } };
  const up = () => { if (held) { held = false; button.classList.remove("on"); end(); } };
  button.addEventListener("pointerdown", (e) => { if (e.button === 0) { button.setPointerCapture(e.pointerId); down(e); } });
  for (const n of ["pointerup", "pointercancel", "blur"]) button.addEventListener(n, up);
  button.addEventListener("keydown", (e) => { if ((e.key === " " || e.key === "Enter") && !e.repeat) down(e); });
  button.addEventListener("keyup", up);
  button.addEventListener("contextmenu", (e) => e.preventDefault());
}
for (const b of document.querySelectorAll("#move button, #zoom button"))
  hold(b, () => steer({ x: (b.dataset.x ?? 0) / 2, y: (b.dataset.y ?? 0) / 2, zoom: (b.dataset.zoom ?? 0) / 2 }), () => steer(null));
$("go").onclick = () => command({ action: "goto", preset: preset.value }).then(() => report(null), report);

// Speaking: a WebRTC connection of its own, with the microphone. The camera is silent meanwhile.
let voice = null;
async function beginSpeaking() {
  const mine = (voice = { pc: new RTCPeerConnection() });
  speak.textContent = "Connecting …";
  report(null);
  try {
    mine.stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true } });
    if (mine.over) return endSpeaking(mine);
    mine.pc.addTransceiver(mine.stream.getAudioTracks()[0], { direction: "sendonly", streams: [mine.stream] });
    await mine.pc.setLocalDescription(await mine.pc.createOffer());
    const r = await fetch(`/speak/${encodeURIComponent(camera)}`, { method: "POST", body: mine.pc.localDescription.sdp, headers: { ...login, "Content-Type": "application/sdp" } });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error ?? `HTTP status ${r.status}`);
    mine.session = r.headers.get("Location");
    await mine.pc.setRemoteDescription({ type: "answer", sdp: await r.text() });
    if (mine.over) return endSpeaking(mine);
    mine.pc.onconnectionstatechange = () => {
      if (mine.pc.connectionState === "connected" && !mine.over) {
        speak.textContent = "Speak now";
        if (current) mine.wasMuted = current.video.muted, current.video.muted = true;
      }
      if (mine.pc.connectionState === "failed") endSpeaking(mine, new Error("the sound does not get through"));
    };
  } catch (e) {
    endSpeaking(mine, e.name === "NotAllowedError" ? new Error("this page may not use the microphone") : e.name === "NotFoundError" ? new Error("there is no microphone") : e);
  }
}
function endSpeaking(mine, error) {
  if (!mine) return;
  mine.over = true;
  mine.stream?.getTracks().forEach((t) => t.stop());
  if (mine.session) fetch(mine.session, { method: "DELETE", keepalive: true }).catch(() => {});
  mine.session = null;
  mine.pc.close();
  if (mine.wasMuted === false && current) current.video.muted = false;
  if (error) report(error);
  if (voice === mine) {
    voice = null;
    speak.textContent = "Hold to speak";
  }
}
hold(speak, beginSpeaking, () => {
  const mine = voice;
  if (!mine) return;
  mine.over = true;
  // The last words are still on their way.
  setTimeout(() => endSpeaking(mine), mine.session ? 300 : 0);
});

sound.onclick = () => {
  if (current) current.video.muted = false;
  sound.hidden = true;
};
addEventListener("pagehide", () => {
  endSpeaking(voice);
  current?.close();
});
addEventListener("hashchange", () => location.reload());
document.title = camera || "Camera";
if (camera) connect(), follow();
else message.textContent = "The address must end with #camera=… and the id of a camera.";
