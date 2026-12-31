import { h, update, icon, state, toast, confirmDialog } from "./dom.js";
import { Chart } from "./chart.js";

const app = document.getElementById("app");
const PROTOCOLS = { rtsp: "RTSP", rtsps: "RTSPS", rtmp: "RTMP", rtmps: "RTMPS", srt: "SRT", webrtc: "WebRTC", hls: "HLS", dash: "DASH", rtp: "RTP", http: "HTTP", https: "HTTPS", udp: "UDP", device: "Local device", ndi: "NDI", gb28181: "GB/T 28181" };

// ---------------------------------------------------------------- server

class ApiError extends Error {}
async function api(method, path, body) {
  let r;
  try {
    r = await fetch(path, { method, headers: body === undefined ? {} : { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError("The relay does not answer.");
  }
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "/api/login") { showLogin(); throw new ApiError("Sign in again."); }
  if (!r.ok) throw new ApiError(sentence(data.error ?? `Error ${r.status}`));
  return data;
}
const sentence = (s) => { s = s.charAt(0).toUpperCase() + s.slice(1); return /[.!?]$/.test(s) ? s : s + "."; };

// Runs an action of a button and says what went wrong.
const run = (fn, done) => async (e) => {
  const button = e?.currentTarget ?? e?.target;
  if (button?.disabled !== undefined) button.disabled = true;
  try { await fn(e); if (done) toast(done); } catch (x) { toast(x.message); } finally { if (button?.disabled !== undefined) button.disabled = false; }
};

// ---------------------------------------------------------------- formats

const rate = (kbps) => (kbps >= 1000 ? `${(kbps / 1000).toFixed(kbps >= 10000 ? 0 : 1)} Mbit/s` : `${Math.round(kbps)} kbit/s`);
const amount = (b) => (b >= 1e9 ? `${(b / 1e9).toFixed(1)} GB` : b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : `${Math.round(b / 1e3)} kB`);
const clock = (ms) => new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
const day = (ms) => new Date(ms).toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
function duration(s) {
  s = Math.max(0, Math.round(s));
  if (s < 90) return `${s} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172800) { const m = Math.round(s / 60); return `${Math.floor(m / 60)} h ${m % 60} min`; }
  return `${Math.round(s / 86400)} days`;
}
const until = (ms) => duration((ms - now()) / 1000);
let clockOffset = 0;
const now = () => Date.now() + clockOffset;

function cameraState(c) {
  const [level, text] = {
    live: ["good", "Live"], blocked: ["bad", "Blocked"], stalled: ["bad", "No picture"], offline: ["bad", "Offline"],
    waiting: ["warn", "Waiting for the camera"], off: ["off", "Off"],
  }[c.state] ?? ["off", c.state];
  return state(level, text);
}
function encryption(c) {
  if (!c.security.encrypt) return state("warn", "Not encrypted");
  return state("good", "Encrypted");
}
const nextKey = (c) => (c.keys.rotate_s ? `Key ${c.keys.current.id}, next in ${until(c.keys.next.from)}` : `Key ${c.keys.current.id}, changed by hand`);
const SOURCE = { valid: ["good", "Valid"], invalid: ["bad", "Changed"], untrusted: ["serious", "Unknown signer"], unsigned: ["off", "Not signed"], waiting: ["off", "Checking"] };
function signature(c) {
  if (c.security.sign === "relay") return c.signing?.error ? state("bad", "Signing failed") : c.signing ? state("good", "Signed by this relay") : state("off", "Not signed yet");
  if (c.security.sign === "keep") return c.source_signature ? state(...(SOURCE[c.source_signature.state] ?? ["off", "?"])) : state("off", "Signature of the source");
  return state("off", "Not signed");
}
function format(c) {
  const v = c.tracks?.find((t) => t.type === "video"), a = c.tracks?.find((t) => t.type === "audio");
  const names = { h264: "H.264", hevc: "H.265", mjpeg: "MJPEG", mpeg4: "MPEG-4", aac: "AAC", pcm_alaw: "G.711 A-law", pcm_mulaw: "G.711 µ-law", opus: "Opus", adpcm_g726: "G.726", mp2: "MP2", rawvideo: "Uncompressed", wrapped_avframe: "Uncompressed", pcm_s16le: "PCM", pcm_f32le: "PCM" };
  const name = (t) => names[t.codec] ?? t.codec;
  return [v && `${name(v)}${v.width ? ` ${v.width}×${v.height}` : ""}`, a && name(a)].filter(Boolean).join(", ");
}

// ---------------------------------------------------------------- frame

let status, page, timer, events = [], lastEvent = 0;

const NAV = [["#/", "Monitoring"], ["#/security", "Keys and access"], ["#/settings", "Settings"], ["#/log", "Log"]];
function frame(...content) {
  const here = location.hash || "#/";
  const active = here.startsWith("#/camera") || here === "#/add" ? "#/" : here;
  return [h("header", { class: "top" }, h("div", {},
      h("a", { class: "brand", href: "#/" }, h("img", { src: "icon.svg", alt: "" }), status?.name ?? "Camera Relayer"),
      h("nav", {}, NAV.map(([href, text]) => h("a", { href, "aria-current": active === href ? "page" : null }, text))),
      h("button", { class: "plain", onclick: run(async () => { await api("POST", "/api/logout"); showLogin(); }) }, "Sign out"))),
    h("main", {}, ...content)];
}

async function poll() {
  clearTimeout(timer);
  try {
    status = await api("GET", `/api/status?after=${lastEvent}`);
    clockOffset = status.now - Date.now();
    if (status.events.length) {
      lastEvent = status.events.at(-1).id;
      events = [...events, ...status.events].slice(-300);
    }
    page?.lost && (page.lost = false);
    await page?.refresh?.();
  } catch (e) {
    if (!page) return;
    page.lost = true;
    page.refresh?.();
  }
  if (page) timer = setTimeout(poll, 2000);
}

const PAGES = [
  [/^#\/$/, () => monitoring()], [/^#\/add$/, () => cameraForm()], [/^#\/camera\/([\w-]+)$/, (id) => camera(id)],
  [/^#\/camera\/([\w-]+)\/edit$/, (id) => cameraForm(id)], [/^#\/security$/, () => security()], [/^#\/settings$/, () => settings()], [/^#\/log$/, () => log()],
];
async function route() {
  page?.close?.();
  page = null;
  const hash = location.hash || "#/";
  for (const [pattern, open] of PAGES) {
    const m = hash.match(pattern);
    if (!m) continue;
    try {
      status ??= await api("GET", "/api/status");
      page = await open(...m.slice(1));
      app.replaceChildren();
      page.refresh?.();
      scrollTo(0, 0);
      document.title = `${page.title} – ${status.name}`;
      return poll();
    } catch (e) {
      if (!document.querySelector(".login")) update(app, frame(h("div", { class: "notice error" }, e.message)));
      return;
    }
  }
  location.hash = "#/";
}
addEventListener("hashchange", route);

function showLogin() {
  page?.close?.();
  page = null;
  status = undefined;
  events = [];
  lastEvent = 0;
  clearTimeout(timer);
  const error = h("p", { class: "formerror", role: "alert" });
  app.replaceChildren(h("div", { class: "login" }, h("form", { class: "card", onsubmit: async (e) => {
    e.preventDefault();
    try { await api("POST", "/api/login", { password: e.target.password.value }); route(); } catch (x) { error.textContent = x.message; e.target.password.select(); }
  } }, h("div", { class: "brand" }, h("img", { src: "icon.svg", alt: "" }), "Camera Relayer"),
    h("div", { class: "field" }, h("label", { for: "password" }, "Password"), h("input", { id: "password", type: "password", autocomplete: "current-password", required: true })),
    error, h("button", { class: "primary" }, "Sign in"))));
  document.getElementById("password").focus();
}

const lostNotice = () => page?.lost && h("div", { class: "notice error", role: "alert" }, "The relay does not answer. The numbers below are not current.");

// ---------------------------------------------------------------- monitoring

function eventList(camera) {
  const list = events.filter((e) => !camera || e.camera === camera).slice(-100).reverse();
  if (!list.length) return h("p", { class: "muted" }, "Nothing has happened yet.");
  const name = (id) => status.cameras.find((c) => c.id === id)?.name ?? id;
  return h("div", { class: "events", tabindex: "0", role: "region", "aria-label": "Events" }, list.map((e) => h("div", {}, h("span", { class: "muted small" }, clock(e.ms)),
    icon({ info: "off", warn: "warn", error: "bad" }[e.level]), h("span", {}, !camera && e.camera && [h("strong", {}, name(e.camera)), " "], e.text))));
}

function viewerTable(list, withCamera) {
  if (!list.length) return h("p", { class: "muted" }, "Nobody receives video at the moment.");
  const name = (id) => status.cameras.find((c) => c.id === id)?.name ?? id;
  return h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, withCamera && h("th", {}, "Camera"), h("th", {}, "Address"), h("th", {}, "Protocol"), h("th", {}, "Encryption"),
      h("th", {}, "Since"), h("th", { class: "num" }, "Sent"))),
    h("tbody", {}, list.map((v) => h("tr", {}, withCamera && h("td", {}, name(v.camera)), h("td", {}, v.remote), h("td", {}, PROTOCOLS[v.protocol] ?? v.protocol,
      v.lost ? h("span", { class: "small muted" }, `${v.lost} packets lost, ${v.sent_again} sent again`) : null),
      h("td", {}, v.cipher ? v.cipher.replaceAll("_", " ") : state("warn", "None")), h("td", {}, clock(new Date(v.since))), h("td", { class: "num" }, amount(v.bytes)))))));
}

function problems() {
  return Object.entries(status.errors ?? {}).map(([name, text]) => h("div", { class: "notice error" }, `${PROTOCOLS[name] ?? name} is not running. ${sentence(text)} `, h("a", { href: "#/settings" }, "Change the port")));
}

function monitoring() {
  return { title: "Monitoring", refresh() {
    const cams = status.cameras, on = cams.filter((c) => c.enabled), live = on.filter((c) => c.state === "live");
    if (!cams.length)
      return update(app, frame(...problems(), h("section", { class: "card empty" }, h("h1", {}, "Add your first camera"),
        h("p", { class: "muted" }, "The relay connects to it, or the camera sends its stream here. Everything leaves the relay encrypted and signed."), h("a", { class: "button primary", href: "#/add" }, "Add camera"))));
    const sum = (f) => on.reduce((n, c) => n + (c[f] ?? 0), 0);
    update(app, frame(lostNotice(), ...problems(),
      h("div", { class: "head" }, h("h1", { class: "grow" }, "Monitoring"), h("a", { class: "button primary", href: "#/add" }, "Add camera")),
      h("div", { class: "figures" },
        h("div", {}, h("span", { class: "muted" }, "Cameras live"), h("strong", {}, `${live.length} of ${on.length}`)),
        h("div", {}, h("span", { class: "muted" }, "Receivers"), h("strong", {}, String(status.viewers.length))),
        h("div", {}, h("span", { class: "muted" }, "From cameras"), h("strong", {}, rate(sum("bitrate_kbps")))),
        h("div", {}, h("span", { class: "muted" }, "To receivers"), h("strong", {}, rate(sum("output_kbps"))))),
      h("section", { class: "card" }, h("h2", {}, "Cameras"), h("div", { class: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Name", "State", "Stream", "Encryption", "Signature"].map((t) => h("th", {}, t)), h("th", { class: "num" }, "Bit rate"), h("th", { class: "num" }, "Receivers"))),
        h("tbody", {}, cams.map((c) => h("tr", {},
          h("td", {}, h("a", { class: "name", href: `#/camera/${c.id}` }, c.name), h("span", { class: "small muted" }, c.id)),
          h("td", {}, cameraState(c), c.error ? h("span", { class: "small muted" }, sentence(c.error)) : c.state === "live" ? h("span", { class: "small muted" }, `for ${duration(c.uptime_s)}`) : null),
          h("td", {}, format(c) || h("span", { class: "muted" }, "–"), c.protocol && h("span", { class: "small muted" }, `over ${PROTOCOLS[c.protocol] ?? c.protocol}`)),
          h("td", {}, c.enabled ? encryption(c) : "–", c.security.encrypt && c.enabled && h("span", { class: "small muted" }, nextKey(c))),
          h("td", {}, c.enabled ? signature(c) : "–", c.source_signature?.state === "valid" && c.security.sign === "relay" && h("span", { class: "small muted" }, "Signature of the source is valid")),
          h("td", { class: "num" }, c.state === "live" ? rate(c.bitrate_kbps) : "–", c.state === "live" && h("span", { class: "small muted" }, `${c.fps} fps`)),
          h("td", { class: "num" }, String(c.viewers))))))))
      ,
      h("div", { class: "columns" },
        h("section", { class: "card" }, h("h2", {}, "Receivers"), viewerTable(status.viewers, true)),
        h("section", { class: "card" }, h("h2", {}, "Events"), eventList()))));
  } };
}

// ---------------------------------------------------------------- one camera

let hlsLoading;
function loadHls() {
  return (hlsLoading ??= new Promise((ok, fail) => document.head.append(h("script", { src: "vendor/hls.min.js", onload: () => ok(window.Hls), onerror: fail }))));
}

async function camera(id) {
  if (!status.cameras.some((c) => c.id === id)) throw new ApiError("There is no camera with this id.");
  const bitrate = new Chart("Bit rate", rate), fps = new Chart("Frames per second", (v) => `${+v.toFixed(1)} fps`);
  const tokens = await api("GET", "/api/tokens");
  const usable = tokens.filter((t) => (!t.cameras.length || t.cameras.includes(id)) && (!t.expires || t.expires > now()));
  let token = usable[0], pull, pulled = 0, hls, video, shown = false;

  async function play() {
    shown = true;
    self.refresh();
    const Hls = await loadHls();
    video = document.querySelector("video");
    if (!Hls.isSupported()) { video.src = `/hls/${id}/index.m3u8`; return; }
    hls = new Hls({ liveSyncDurationCount: 2 });
    hls.on(Hls.Events.ERROR, (_, d) => { if (d.fatal) d.type === Hls.ErrorTypes.MEDIA_ERROR ? hls.recoverMediaError() : setTimeout(() => hls?.loadSource(`/hls/${id}/index.m3u8`), 2000); });
    hls.loadSource(`/hls/${id}/index.m3u8`);
    hls.attachMedia(video);
    video.play().catch(() => {});
  }
  const copy = (text) => run(async () => { await navigator.clipboard.writeText(text); }, "Copied");

  function addresses(c) {
    const host = status.public_host || location.hostname, p = status.ports, s = c.security.encrypt ? "s" : "";
    const key = c.security.require_token ? (token ? `token=${token.secret}` : "token=…") : "", q = key ? `?${key}` : "";
    const list = [];
    if (c.outputs.rtsp) list.push(["RTSP" + s.toUpperCase(), `rtsp${s}://${host}:${p["rtsp" + s]}/live/${id}${q}`]);
    if (c.outputs.rtmp) list.push(["RTMP" + s.toUpperCase(), `rtmp${s}://${host}:${p["rtmp" + s]}/live/${id}${q}`]);
    if (c.outputs.srt) list.push(["SRT", `srt://${host}:${p.srt}?mode=caller&streamid=${encodeURIComponent(`live/${id}${q}`)}` + (c.security.encrypt ? `&passphrase=${pull?.keys?.current.srt_passphrase ?? "…"}` : "")]);
    if (c.outputs.webrtc && p.webrtc) list.push(["WebRTC", `https://${host}:${p.https}/whep/${id}${q}`], ["Browser", `https://${host}:${p.https}/watch.html#camera=${id}${key && `&${key}`}`]);
    if (c.outputs.rtsp && p.onvif) list.push(["ONVIF", `http://${host}:${p.onvif}/onvif/camera/${id}/device_service`]);
    if (c.outputs.hls) list.push(["HLS", `https://${host}:${p.https}/hls/${id}/index.m3u8${q}`]);
    if (c.outputs.dash) list.push(["DASH", `https://${host}:${p.https}/dash/${id}/manifest.mpd${q}`]);
    return list;
  }

  const self = { title: status.cameras.find((c) => c.id === id).name, close() { hls?.destroy(); hls = null; }, async refresh() {
    const c = status.cameras.find((x) => x.id === id);
    if (!c) { location.hash = "#/"; return; }
    if (c.enabled) {
      const data = await api("GET", `/api/history/${id}`).catch(() => null);
      if (data) { bitrate.set(data.t, [{ name: "From the camera", values: data.in_kbps }, { name: "To receivers", values: data.out_kbps }]); fps.set(data.t, [{ name: "Frames per second", values: data.fps }]); }
      if (c.security.encrypt && c.outputs.srt && pulled !== c.keys.current.id) { pull = await api("GET", `/api/pull/${id}`).catch(() => null); pulled = c.keys.current.id; }
    }
    if (page !== self && page) return;
    const sig = c.source_signature, revoke = async () => {
      if (await confirmDialog("Revoke the current key?", "All receivers of this camera are disconnected at once and need the new key. Do this if a key may be known to somebody else.", "Revoke key", true)) {
        await api("POST", `/api/cameras/${id}/keys`, { revoke: true }); toast("The key was revoked"); poll();
      }
    };
    update(app, frame(lostNotice(),
      h("div", { class: "head" }, h("div", { class: "grow" }, h("h1", {}, c.name)), cameraState(c), h("a", { class: "button", href: `#/camera/${id}/edit` }, "Edit"),
        h("button", { class: "danger", onclick: run(async () => {
          if (!(await confirmDialog(`Remove ${c.name}?`, "Its settings and keys are deleted, and all receivers are disconnected.", "Remove camera", true))) return;
          await api("DELETE", `/api/cameras/${id}`); location.hash = "#/"; toast("Camera removed");
        }) }, "Remove")),
      c.error && h("div", { class: "notice error" }, sentence(c.error)),
      c.state === "blocked" && h("div", { class: "notice error" }, "Nothing is relayed, because this camera is set to require a valid signature and its source has none."),
      h("div", { class: "columns" },
        h("section", { class: "card" }, h("h2", {}, "Picture"),
          !c.outputs.hls ? h("p", { class: "muted" }, "Switch on the HLS output to see the picture here.") : shown ? h("video", { "data-keep": "video", controls: true, muted: true, playsinline: true })
            : h("div", { class: "actions" }, h("button", { disabled: c.state !== "live", onclick: run(play) }, "Show picture"), h("span", { class: "muted small" }, "Uses the encrypted HLS stream.")),
          h("dl", {}, h("dt", {}, "Stream"), h("dd", {}, format(c) || "–"), c.converted && [h("dt", {}, "Video"), h("dd", {}, "Converted to H.264")],
            c.audio_converted && [h("dt", {}, "Audio"), h("dd", {}, "Converted to AAC for RTMP, SRT, HLS and DASH, for WebRTC to Opus if needed")], h("dt", {}, "Received over"), h("dd", {}, PROTOCOLS[c.protocol] ?? c.protocol ?? "–"),
            (c.control?.events || c.control?.error) && [h("dt", {}, "Reports now"), h("dd", {}, c.control.error ? sentence(c.control.error) : c.control.active.map((a) => a.text).join(", ") || "Nothing")],
            c.outputs.webrtc && [h("dt", {}, "Live"), h("dd", {}, h("a", { href: `/watch.html#camera=${id}`, target: "_blank", rel: "noopener" }, c.control?.ptz || c.control?.talk ? "Watch and control" : "Watch"))],
            c.uptime_s > 0 && [h("dt", {}, "Live for"), h("dd", {}, duration(c.uptime_s))], c.dropped > 0 && [h("dt", {}, "Dropped packets"), h("dd", {}, String(c.dropped))])),
        h("section", { class: "card" }, h("h2", {}, "Protection"),
          h("dl", {}, h("dt", {}, "Encryption"), h("dd", {}, encryption(c)),
            c.security.encrypt && [h("dt", {}, "Key"), h("dd", {}, `Number ${c.keys.current.id}, in use since ${clock(c.keys.current.from)}`), h("dt", {}, "Next change"), h("dd", {}, c.keys.rotate_s ? `in ${until(c.keys.next.from)}` : "only by hand")],
            h("dt", {}, "Signature"), h("dd", {}, signature(c)),
            c.signing && [h("dt", {}, "Signing key"), h("dd", { class: "mono" }, c.signing.serial.slice(0, 16)), h("dt", {}, "Signatures"), h("dd", {}, `${c.signing.signatures} since the stream started`)],
            sig && [h("dt", {}, "Source"), h("dd", {}, state(...(SOURCE[sig.state] ?? ["off", sig.state])), sig.detail && h("span", { class: "small muted" }, ` ${sentence(sig.detail)}`),
              sig.valid + sig.invalid > 0 && h("div", { class: "small muted" }, `${sig.valid} parts valid, ${sig.invalid} changed, ${sig.incomplete} incomplete. Signed by ${sig.signer || "an unknown device"}.`))]),
          c.security.encrypt && c.enabled && h("div", { class: "actions" }, h("button", { onclick: run(async () => { await api("POST", `/api/cameras/${id}/keys`, { revoke: false }); poll(); }, "New key in use") }, "Change key now"),
            h("button", { class: "danger", onclick: run(revoke) }, "Revoke key")))),
      c.enabled && h("div", { class: "columns" }, bitrate.el, fps.el),
      c.enabled && h("section", { class: "card" }, h("div", { class: "head" }, h("h2", { class: "grow" }, "Addresses for receivers"),
          c.security.require_token && usable.length > 1 && h("select", { "aria-label": "Access token", "data-keep": "token", onchange: (e) => { token = usable[e.target.selectedIndex]; self.refresh(); } }, usable.map((t) => h("option", {}, t.name)))),
        c.security.require_token && !token && h("p", {}, "Receivers need an access token. ", h("a", { href: "#/security" }, "Create one")),
        addresses(c).map(([name, url]) => h("div", { class: "address" }, h("strong", {}, name), h("code", {}, url), h("button", { onclick: copy(url), "aria-label": `Copy the ${name} address` }, "Copy"))),
        c.security.encrypt && c.outputs.srt && c.keys.rotate_s > 0 && h("p", { class: "muted small" }, "The SRT passphrase changes with the key. Connections that are open stay open. Another camera relayer gets the new keys by itself.")),
      c.push?.length > 0 && h("section", { class: "card" }, h("h2", {}, "Sent to other servers"), h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Destination"), h("th", {}, "State"), h("th", { class: "num" }, "Sent"), h("th", {}, ""))),
        h("tbody", {}, c.push.map((p) => h("tr", {}, h("td", {}, p.target), h("td", {}, p.state === "running" ? state("good", "Sending") : p.state === "waiting" ? state("off", "Waiting for the camera") : state("bad", "Not connected"), p.error && h("span", { class: "small muted" }, sentence(p.error))),
          h("td", { class: "num" }, amount(p.bytes)), h("td", { class: "num" }, p.target.startsWith("rtp:") && c.state === "live" && h("a", { href: `/sdp/${id}/${p.id}.sdp`, download: `${id}.sdp` }, "SDP file")))))))),
      c.enabled && h("section", { class: "card" }, h("h2", {}, "Receivers"), viewerTable(status.viewers.filter((v) => v.camera === id))),
      h("section", { class: "card" }, h("h2", {}, "Events"), eventList(id))));
  } };
  return self;
}

// ---------------------------------------------------------------- forms

let ids = 0;
function field(label, input, hint, wide) {
  const id = `f${++ids}`;
  input.id = id;
  if (hint) input.setAttribute("aria-describedby", id + "h");
  return h("div", { class: wide ? "field wide" : "field" }, h("label", { for: id }, label), input, hint && h("span", { class: "muted small", id: id + "h" }, hint));
}
const text = (name, value, more) => h("input", { name, value: value ?? "", autocomplete: "off", spellcheck: "false", ...more });
const check = (name, checked, label, more) => { const id = `f${++ids}`; return h("div", { class: "check" }, h("input", { type: "checkbox", id, name, checked, ...more }), h("label", { for: id }, label)); };
function select(name, value, options, more) {
  const s = h("select", { name, ...more }, Object.entries(options).map(([v, t]) => h("option", { value: v }, t)));
  s.value = value;
  return s;
}
const newKey = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => (b % 36).toString(36)).join("");

async function cameraForm(id) {
  const old = id ? await api("GET", `/api/cameras/${id}`) : null;
  const c = old ?? { id: "", name: "", enabled: true, input: { type: "pull", transport: "tcp", verify_tls: true, protocol: "srt", publish_key: "" },
    security: { encrypt: true, rotate_seconds: 3600, sign: "relay", verify: "report", require_token: true }, outputs: { rtsp: true, rtmp: true, srt: true, webrtc: true, hls: true, dash: true, ndi: false }, segment_seconds: 2, push: [], control: { url: "", user: "", password: "", profile: "", events: true, talk: true } };
  const i = c.input, s = c.security, k = c.control;
  const type = select("type", i.type, { pull: "The relay connects to the camera", push: "The camera sends to the relay", device: "USB camera or capture card", gb28181: "GB/T 28181 camera or recorder", ndi: "NDI source", rtp: "RTP packets from the network", relay: "Another camera relayer" }, { onchange: () => source() });
  const box = h("div", { class: "fields" }), error = h("p", { class: "formerror", role: "alert" });
  const host = status.public_host || location.hostname;
  const publishKey = i.publish_key || newKey();
  let relayProtocol = i.protocol;

  // ONVIF: cameras in the network, then the streams of the chosen one.
  function finder() {
    const list = h("div", { class: "checks" }), note = h("p", { class: "muted small", role: "status" });
    const device = text("onvif_device", "", { placeholder: "192.168.1.20" }), user = text("onvif_user", ""), password = text("onvif_password", "", { type: "password", autocomplete: "off" });
    const ask = async (what, path, body, show) => {
      list.replaceChildren();
      note.textContent = what;
      try { show(await api("POST", path, body)); } catch (x) { note.textContent = x.message; }
    };
    const find = () => ask("Searching …", "/api/onvif/find", {}, (found) => {
      note.textContent = found.length ? "Choose a camera, enter its user and password, and show its streams." : "No ONVIF cameras answer. They must be in the same network as the relay.";
      list.replaceChildren(...found.map((f) => h("button", { type: "button", onclick: () => { device.value = f.url; user.focus(); } }, `${f.name || f.address} (${f.address})`)));
    });
    const streams = () => ask("Asking the camera …", "/api/onvif/streams", { device: device.value, user: user.value, password: password.value }, (r) => {
      note.textContent = "Choose a stream.";
      list.replaceChildren(...r.profiles.map((p) => h("button", { type: "button", onclick: () => { box.querySelector("[name=url]").value = p.url; Object.entries({ onvif_url: r.url, onvif_login: user.value, onvif_secret: password.value }).forEach(([n, v]) => { form.elements[n].value = v; }); profile = p.token; note.textContent = "The address is filled in."; list.replaceChildren(); } }, `${p.name || p.token}: ${p.codec} ${p.width} × ${p.height}`)));
    });
    return h("details", { class: "field wide" }, h("summary", {}, "Find cameras (ONVIF)"), h("div", { class: "fields" }, field("Address of the camera", device), field("User", user), field("Password", password)),
      h("div", { class: "actions" }, h("button", { type: "button", onclick: find }, "Search in the network"), h("button", { type: "button", onclick: streams }, "Show streams")), note, list);
  }

  // Sources that the relay can list. The name of the camera is filled in if it has none yet.
  const called = (name) => {
    const f = form.elements;
    if (old || f.name.value) return;
    f.name.value = name;
    if (!f.id.value) f.id.value = name.normalize("NFD").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40);
  };
  // A selection that keeps its value, also if it is not in the list.
  const fill = (s, value, options) => {
    if (value && !options.some(([v]) => v === value)) options.push([value, `${value} (not connected)`]);
    s.replaceChildren(...options.map(([v, t]) => h("option", { value: v }, t)));
    s.value = value ?? "";
  };
  const listed = {
    device() {
      let devices = [];
      const note = h("p", { class: "muted small wide", role: "status" });
      const device = select("device", "", {}, { onchange: () => { modes(); called(device.selectedOptions[0].text); } }), sound = select("sound", "", {});
      const size = select("size", "", {}), fps = select("fps", "", {}), format = select("format", "", {}), connector = select("connector", "", {}), plug = field("Connector", connector);
      let first = true;
      const modes = () => {
        const d = devices.find((x) => x.id === device.value) ?? { modes: [], connectors: [], error: "" }, once = (l) => [...new Set(l)];
        const was = (v, saved) => (first ? saved : v.value);
        fill(size, was(size, i.width ? `${i.width}x${i.height}` : ""), [["", "Automatic"], ...once(d.modes.map((m) => `${m.width}x${m.height}`)).map((x) => [x, x.replace("x", " × ")])]);
        fill(fps, was(fps, i.fps ? String(i.fps) : ""), [["", "Automatic"], ...once(d.modes.flatMap((m) => m.fps)).sort((a, b) => b - a).map((x) => [String(x), String(Math.round(x * 100) / 100)])]);
        fill(format, was(format, i.format), [["", "Automatic"], ...once(d.modes.map((m) => m.format)).map((x) => [x, { mjpeg: "MJPEG", h264: "H.264" }[x] ?? `Uncompressed (${x})`])]);
        fill(connector, was(connector, i.connector >= 0 ? String(i.connector) : ""), [["", "As it is set"], ...d.connectors.map((x) => [String(x.id), x.name])]);
        plug.hidden = connector.options.length < 2;
        first = false;
        note.textContent = d.error ? d.error + "." : devices.length ? "" : "No camera or capture card found at the computer of the relay.";
      };
      const load = async () => {
        note.textContent = "Searching …";
        try {
          const r = await api("POST", "/api/devices/find", {});
          devices = r.devices;
          fill(device, device.value || (i.type === "device" ? i.device : devices[0]?.id), devices.map((d) => [d.id, devices.some((o) => o !== d && o.name === d.name) && d.place ? `${d.name} (${d.place})` : d.name]));
          fill(sound, sound.value || i.sound, [["", "None"], ...r.microphones.map((m) => [m.id, m.name])]);
          modes();
          if (device.value) called(device.selectedOptions[0].text);
        } catch (x) { note.textContent = x.message; }
      };
      box.replaceChildren(field("Device", device, "At the computer on which the relay runs. Its pictures are converted to H.264, which takes processor time."), plug, field("Size", size), field("Pictures per second", fps), field("Format", format), field("Sound", sound), note,
        h("div", { class: "actions wide" }, h("button", { type: "button", onclick: load }, "Search again")));
      load();
    },
    ndi() {
      const names = h("datalist", { id: "ndi-sources" }), note = h("p", { class: "muted small wide", role: "status" });
      const device = text("device", i.type === "ndi" ? i.device : "", { required: true, list: "ndi-sources", placeholder: "COMPUTER (Camera)", onchange: () => called(/\((.*)\)$/.exec(device.value)?.[1] ?? device.value) }), address = text("address", i.address);
      const load = async () => {
        note.textContent = "Searching …";
        try {
          const list = await api("POST", "/api/ndi/find", { hosts: address.value.split(":")[0] });
          names.replaceChildren(...list.map((x) => h("option", { value: x.name })));
          note.textContent = list.length ? `Found: ${list.map((x) => x.name).join(", ")}` : "No NDI source answers in the network of the relay.";
        } catch (x) { note.textContent = x.message; }
      };
      box.replaceChildren(field("NDI source", device), names, field("Address", address, "Only if the search does not find it: the computer or camera that sends it."), note, h("div", { class: "actions wide" }, h("button", { type: "button", onclick: load }, "Search again")),
        h("p", { class: "muted small wide" }, "The pictures are converted to H.264, which takes processor time. NDI® is a registered trademark of Vizrt NDI AB, https://ndi.video. The relay uses the NDI library if it is installed on its computer."));
      load();
    },
    gb28181() {
      const note = h("p", { class: "muted small wide", role: "status" }), entries = h("p", { class: "wide" });
      const on = h("button", { type: "button", onclick: run(async () => { await api("PUT", "/api/settings", { gb28181: { enabled: true } }); await load(); }) }, "Switch on GB/T 28181");
      const id = (name, value) => text(name, value, { required: true, pattern: "[0-9]{20}", maxlength: 20, inputmode: "numeric" });
      const device = id("device", i.type === "gb28181" ? i.device : ""), channel = id("channel", i.channel);
      const list = select("registered", "", {}, { onchange: () => { const [d, c, name] = JSON.parse(list.value || "[]"); if (d) { device.value = d; channel.value = c; called(name); } } });
      const load = async () => {
        const all = await api("GET", "/api/settings"), g = all.gb28181;
        on.hidden = g.enabled;
        entries.textContent = g.enabled ? `Enter this in the camera: SIP server ${host}, port ${all.ports.sip}, server id ${g.id}, domain ${g.id.slice(0, 10)}, password ${g.password}` : "Cameras register with the relay over GB/T 28181. This is switched off.";
        if (!g.enabled) return;
        note.textContent = "Asking the devices …";
        const found = await api("POST", "/api/gb28181/find", {});
        const cameras = found.devices.flatMap((d) => d.cameras.map((c) => [JSON.stringify([d.id, c.id, c.name || c.id]), `${c.name || c.id} – ${d.address}${c.online ? "" : ", offline"}`]));
        fill(list, "", [["", cameras.length ? "Choose a camera" : "None"], ...cameras]);
        note.textContent = cameras.length ? "Or enter the ids of a camera that will register later." : "No camera has registered yet. You can enter its ids already.";
      };
      const again = () => load().catch((x) => { note.textContent = x.message; });
      box.replaceChildren(entries, h("div", { class: "actions wide" }, on, h("button", { type: "button", onclick: again }, "Refresh")), field("Registered", list), note, field("Id of the device", device), field("Id of the camera", channel),
        field("Video over", select("media", i.media ?? "udp", { udp: "UDP", tcp: "TCP, opened by the camera", "tcp-active": "TCP, opened by the relay" })), field("Stream", select("stream", String(i.stream ?? 0), { 0: "Main stream", 1: "Sub stream, smaller" })));
      again();
    },
  };

  function source() {
    if (listed[type.value]) return listed[type.value]();
    const verify = check("verify_tls", i.verify_tls, "Check the certificate of the source. Many cameras have a certificate of their own: add it to the trusted certificates in the settings, or switch this off.");
    verify.classList.add("wide");
    if (type.value === "pull")
      box.replaceChildren(field("Address of the camera", text("url", i.url, { required: true, placeholder: "rtsp://user:password@192.168.1.20/stream1" }), "RTSP(S), RTMP(S), SRT, HLS, DASH, HTTP (MJPEG, FLV, TS), MPEG-TS over UDP and RTP, or WebRTC with whep:// and wheps://, a token as wheps://:token@host/…", true),
        finder(), field("RTSP transport", select("transport", i.transport, { tcp: "TCP (reliable)", udp: "UDP", multicast: "UDP multicast", http: "HTTP tunnel" }), "For the HTTP tunnel, the address needs the port for HTTP, often 80."), verify);
    else if (type.value === "push") {
      const key = text("publish_key", publishKey, { required: true, pattern: "[^ ,=&?\\/#]+", oninput: () => show() });
      const list = h("dl", {});
      const show = () => { const n = c.id || form.elements.id?.value || "camera"; update(list, [["RTMP", `rtmp://${host}:${status.ports.rtmp}/live/${n}?key=${key.value}`], ["RTMPS", `rtmps://${host}:${status.ports.rtmps}/live/${n}?key=${key.value}`],
        ["RTSP", `rtsp://${host}:${status.ports.rtsp}/live/${n}?key=${key.value}`], ["RTSPS", `rtsps://${host}:${status.ports.rtsps}/live/${n}?key=${key.value}`], ["SRT", `srt://${host}:${status.ports.srt}?streamid=publish:live/${n}?key=${key.value}`], ["WebRTC", `https://${host}:${status.ports.https}/whip/${n}?key=${key.value}`]].map(([a, b]) => [h("dt", {}, a), h("dd", { class: "mono" }, b)]).flat()); };
      box.replaceChildren(field("Publish key", key, "Only a camera that knows this key can send."), field("SRT passphrase", text("publish_passphrase", i.publish_passphrase, { minlength: 10, maxlength: 79 }), "Optional, 10 to 79 characters. Encrypts the way from the camera to the relay."),
        h("div", { class: "field wide" }, h("strong", {}, "Enter one of these addresses in the camera"), list));
      box.show = show;
      show();
    } else if (type.value === "rtp")
      box.replaceChildren(field("Session description (SDP)", h("textarea", { name: "sdp", required: true, value: i.sdp ?? "", placeholder: "v=0\nm=video 5004 RTP/AVP 96\na=rtpmap:96 H264/90000" }), "The sender provides it. The ports in it are opened on this relay. SRTP keys in a=crypto lines are used.", true));
    else {
      const port = field("Local RTP port", text("rtp_port", i.rtp_port || "", { type: "number", min: 1024, max: 65532 }), "Add this relay as a destination there: rtp://this-relay:port. Four ports from this one on are used.");
      const protocol = select("protocol", relayProtocol, { srt: "SRT", rtsp: "RTSP", rtmp: "RTMP", hls: "HLS", dash: "DASH", rtp: "RTP" }, { onchange: (e) => { relayProtocol = e.target.value; port.hidden = relayProtocol !== "rtp"; } });
      port.hidden = relayProtocol !== "rtp";
      box.replaceChildren(field("Address of the other relay", text("url", i.url, { required: true, placeholder: "https://relay.example:8443" })), field("Camera id there", text("camera", i.camera, { required: true })),
        field("Access token", text("token", i.token, { required: true }), "Create it on the other relay under Keys and access."), field("Protocol", protocol, "Key changes of the other relay are followed with every protocol."), port, verify);
    }
  }

  let profile = k.profile;
  const targets = h("div", { class: "field" });
  function addTarget(p) {
    const el = h("div", { class: "target fields" }, field("Address", text("push_url", p.url, { required: true, placeholder: "rtmps://live.example/app/key" }), "rtmps, rtsps, srt, whips (WebRTC) or rtp. Unencrypted cameras can also use rtmp, rtsp and whip.", true),
      field("SRT passphrase", text("push_passphrase", p.passphrase)), field("SRT stream id", text("push_stream_id", p.stream_id)),
      h("div", { class: "checks wide" }, check("push_enabled", p.enabled ?? true, "Send"), check("push_verify", p.verify_tls ?? true, "Check the certificate"), h("button", { type: "button", class: "plain", onclick: () => el.remove() }, "Remove destination")));
    el.target = p;
    targets.append(el);
  }
  c.push.forEach(addTarget);

  const save = async (e) => {
    e.preventDefault();
    const f = form.elements, get = (n) => f[n]?.value ?? "", on = (n) => f[n]?.checked ?? true;
    const body = { id: c.id || get("id"), name: get("name"), enabled: on("enabled"),
      input: { ...i, type: type.value, url: get("url"), transport: get("transport") || "tcp", verify_tls: on("verify_tls"), publish_key: get("publish_key"), publish_passphrase: get("publish_passphrase"), sdp: get("sdp"),
        camera: get("camera"), token: get("token"), protocol: get("protocol") || "srt", rtp_port: Number(get("rtp_port")) || 0,
        device: get("device"), channel: get("channel"), media: get("media") || "udp", stream: Number(get("stream")) || 0, address: get("address"), width: Number(get("size").split("x")[0]) || 0, height: Number(get("size").split("x")[1]) || 0,
        fps: Number(get("fps")) || 0, format: get("format"), connector: get("connector") === "" ? -1 : Number(get("connector")), sound: get("sound") },
      security: { encrypt: on("encrypt"), rotate_seconds: Math.round(Number(get("rotate")) * 60), sign: get("sign"), verify: get("verify"), require_token: on("require_token") },
      control: { url: get("onvif_url"), user: get("onvif_login"), password: get("onvif_secret"), profile, events: on("onvif_events"), talk: on("talk") },
      outputs: Object.fromEntries(["rtsp", "rtmp", "srt", "webrtc", "hls", "dash", "ndi"].map((p) => [p, on("out_" + p)])), segment_seconds: Number(get("segment")),
      push: [...targets.children].map((t) => { const q = (n) => t.querySelector(`[name=${n}]`); return { id: t.target.id, url: q("push_url").value, passphrase: q("push_passphrase").value, stream_id: q("push_stream_id").value, enabled: q("push_enabled").checked, verify_tls: q("push_verify").checked }; }) };
    submit.disabled = true;
    try {
      await (old ? api("PUT", `/api/cameras/${c.id}`, body) : api("POST", "/api/cameras", body));
      status = await api("GET", "/api/status");
      location.hash = `#/camera/${body.id}`;
      toast(old ? "Saved" : "Camera added");
    } catch (x) { error.textContent = x.message; error.scrollIntoView({ block: "center" }); } finally { submit.disabled = false; }
  };
  const submit = h("button", { class: "primary" }, old ? "Save" : "Add camera");
  let form = { elements: {} };
  source();
  form = h("form", { onsubmit: save },
    h("section", { class: "card" }, h("h2", {}, "Camera"), h("div", { class: "fields" }, field("Name", text("name", c.name, { required: true, maxlength: 100, placeholder: "Front gate" })),
      field("Id", text("id", c.id, { required: true, disabled: !!old, pattern: "[A-Za-z0-9_\\-]{1,40}", placeholder: "front-gate", oninput: () => box.show?.() }), "Part of the addresses. Letters, digits, - and _."), field("Source", type)), box, check("enabled", c.enabled, "Relay this camera")),
    h("section", { class: "card" }, h("h2", {}, "Control"), h("p", { class: "muted small" }, "Moving the camera and what it reports, such as motion, go over ONVIF. For a camera of another relay, that relay does it. GB/T 28181 cameras need nothing here."),
      h("div", { class: "fields" }, field("ONVIF address", text("onvif_url", k.url, { placeholder: "192.168.1.20", oninput: () => { profile = ""; } }), "Empty without ONVIF."), field("User", text("onvif_login", k.user), "Empty: as in the address of the stream."),
        field("Password", text("onvif_secret", k.password, { type: "password", autocomplete: "off" }))),
      check("onvif_events", k.events, "Receive what the camera reports"), check("talk", k.talk, "Allow speaking through the camera, if it has a loudspeaker")),
    h("section", { class: "card" }, h("h2", {}, "Protection"), check("encrypt", s.encrypt, "Encrypt everything that leaves the relay (RTSPS, RTMPS, SRTP, WebRTC, SRT with AES-256, HLS with AES-128, DASH with Common Encryption). Unencrypted connections are refused."),
      check("require_token", s.require_token, "Receivers need an access token"),
      h("div", { class: "fields" }, field("Change the encryption key every (minutes)", text("rotate", s.rotate_seconds / 60, { type: "number", min: 0, max: 44640, step: "any", required: true }), "0: only by hand. Receivers are not interrupted."),
        field("Signature", select("sign", s.sign, { relay: "Sign with the key of this relay", keep: "Pass on the signature of the source", off: "Do not sign" }), "ONVIF Media Signing, part of the video itself."),
        field("Signature of the source", select("verify", s.verify, { report: "Check and report", require: "Relay only if it is valid", off: "Do not check" }), "Signers are recognised by the trusted certificates in the settings."))),
    h("section", { class: "card" }, h("h2", {}, "Outputs"), h("div", { class: "checks" }, ["rtsp", "rtmp", "srt", "webrtc", "hls", "dash"].map((p) => check("out_" + p, c.outputs[p], PROTOCOLS[p])), check("out_ndi", c.outputs.ndi, "NDI, visible for everybody in the network")),
      h("p", { class: "muted small" }, "NDI has neither encryption nor access tokens, and the signature is lost. It is only possible for cameras without encryption, and needs the NDI library on the computer of the relay."),
      h("div", { class: "fields" }, field("Segment length for HLS and DASH (seconds)", text("segment", c.segment_seconds, { type: "number", min: 0.5, max: 20, step: 0.5, required: true }), "Shorter means less delay. Segments end at keyframes of the camera."))),
    h("section", { class: "card" }, h("div", { class: "head" }, h("h2", { class: "grow" }, "Send to other servers"), h("button", { type: "button", onclick: () => addTarget({}) }, "Add destination")),
      h("p", { class: "muted small" }, "RTP is sent as SRTP if the camera is encrypted. The page of the camera then has the SDP file with the keys."), targets),
    error, h("div", { class: "actions" }, submit, h("a", { class: "button", href: old ? `#/camera/${c.id}` : "#/" }, "Cancel")));
  form.dataset.keep = "form";
  const title = old ? `Edit ${c.name}` : "Add camera";
  return { title, refresh: () => update(app, frame(h("h1", {}, title), form)) };
}

// ---------------------------------------------------------------- keys and access

function certificate(c) {
  return [h("dt", {}, "Serial number"), h("dd", { class: "mono" }, c.serial), h("dt", {}, "SHA-256"), h("dd", { class: "mono" }, c.sha256), h("dt", {}, "Valid until"), h("dd", {}, day(c.not_after))];
}

async function security() {
  let tokens = await api("GET", "/api/tokens");
  const reload = async () => { tokens = await api("GET", "/api/tokens"); self.refresh(); };

  const create = h("form", { "data-keep": "create", onsubmit: async (e) => {
    e.preventDefault();
    const f = e.target.elements, days = Number(f.days.value);
    await run(async () => {
      await api("POST", "/api/tokens", { name: f.name.value, cameras: [...f.cameras.selectedOptions].map((o) => o.value).filter(Boolean), expires: days ? Math.round(now() + days * 86400000) : 0, control: f.control.checked });
      e.target.reset();
      await reload();
    }, "Access token created")();
  } }, h("div", { class: "fields" }, field("Receiver", text("name", "", { required: true, maxlength: 100, placeholder: "Control room" })),
    field("Cameras", h("select", { name: "cameras" }, h("option", { value: "" }, "All cameras"), status.cameras.map((c) => h("option", { value: c.id }, c.name)))),
    field("Valid for (days)", text("days", "", { type: "number", min: 1, max: 3650, placeholder: "Unlimited" }))), check("control", false, "May move the cameras and speak through them"), h("div", { class: "actions" }, h("button", { class: "primary" }, "Create token")));

  const own = h("form", { "data-keep": "own", onsubmit: async (e) => {
    e.preventDefault();
    if (!(await confirmDialog("Replace the root certificate?", "Everybody who trusts the current one has to trust the new one: receivers, browsers and programs that check signatures.", "Replace", true))) return;
    await run(async () => { await api("POST", "/api/signing/root", { cert: e.target.cert.value, key: e.target.key.value }); e.target.reset(); poll(); }, "The root certificate was replaced")();
  } }, field("Root certificate (PEM)", h("textarea", { name: "cert", required: true })), field("Private key (PEM)", h("textarea", { name: "key", required: true }), "It is stored encrypted on the relay."), h("div", { class: "actions" }, h("button", {}, "Use this root")));

  const self = { title: "Keys and access", refresh() {
    const { root, signing, server, history } = status.identity;
    update(app, frame(lostNotice(), h("h1", {}, "Keys and access"),
      h("section", { class: "card" }, h("h2", {}, "Access tokens"), h("p", { class: "muted" }, "Every receiver should have its own token, so that it can be removed alone."),
        tokens.length > 0 && h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Receiver", "Cameras", "Token", "Allowed", "Valid until", ""].map((t) => h("th", {}, t)))),
          h("tbody", {}, tokens.map((t) => h("tr", {}, h("td", {}, t.name), h("td", {}, t.cameras.length ? t.cameras.map((c) => status.cameras.find((x) => x.id === c)?.name ?? c).join(", ") : "All"), h("td", { class: "mono" }, t.secret), h("td", {}, t.control ? "Watch and control" : "Watch"),
            h("td", {}, t.expires ? (t.expires < now() ? state("bad", "Expired") : day(t.expires)) : "Unlimited"), h("td", { class: "num" }, h("button", { class: "danger", "aria-label": `Remove the token of ${t.name}`, onclick: run(async () => {
              if (!(await confirmDialog(`Remove the token of ${t.name}?`, "It cannot connect again. Connections that are open now end when you revoke the key of the camera.", "Remove token", true))) return;
              await api("DELETE", `/api/tokens/${t.id}`); await reload();
            }) }, "Remove"))))))), create,
        status.ports.onvif > 0 && [h("dl", {}, h("dt", {}, "Video management systems (ONVIF)"), h("dd", { class: "mono" }, `http://${status.public_host || location.hostname}:${status.ports.onvif}/onvif/device_service`)),
          h("p", { class: "muted small" }, "One device with all cameras that the token allows. Any user name, and the token as the password. Programs that expect a device for each camera find those addresses on the pages of the cameras.")]),
      h("div", { class: "columns" },
        h("section", { class: "card" }, h("div", { class: "head" }, h("h2", { class: "grow" }, "Signing key"), h("button", { onclick: run(async () => { await api("POST", "/api/signing/key", {}); poll(); }, "New signing key in use") }, "Change key now")),
          h("p", { class: "muted" }, "Signs the video of all cameras. Receivers need nothing when it changes: its certificate is part of the video."),
          h("dl", {}, h("dt", {}, "In use since"), h("dd", {}, day(signing.from)), h("dt", {}, "Next change"), h("dd", {}, status.signing_hours ? `in ${until(signing.from + status.signing_hours * 3600000)}` : "only by hand"), certificate(signing).slice(0, 2)),
          history.length > 0 && h("details", {}, h("summary", {}, `${history.length} earlier keys`), h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Serial number"), h("th", {}, "From"), h("th", {}, "Until"))),
            h("tbody", {}, history.map((k) => h("tr", {}, h("td", { class: "mono" }, k.serial.slice(0, 16)), h("td", {}, day(k.from)), h("td", {}, day(k.until))))))))),
        h("section", { class: "card" }, h("div", { class: "head" }, h("h2", { class: "grow" }, "Root certificate"), h("a", { class: "button", href: "/root.pem", download: "camera-relayer-root.pem" }, "Download")),
          h("p", { class: "muted" }, "Receivers trust this one certificate. It proves the signatures in the video and the identity of this relay for HTTPS, RTSPS and RTMPS."),
          h("dl", {}, certificate(root)),
          h("details", {}, h("summary", {}, "Use a root of your own"), own))),
      h("section", { class: "card" }, h("h2", {}, "Server certificate"), h("dl", {}, h("dt", {}, "Names"), h("dd", {}, server.names.join(", ")), h("dt", {}, "In use since"), h("dd", {}, day(server.from)), certificate(server).slice(0, 2), certificate(server).slice(4)),
        h("p", { class: "muted small" }, "It is replaced by itself. A certificate of your own can be entered in the settings."))));
  } };
  return self;
}

// ---------------------------------------------------------------- settings

async function settings() {
  const s = await api("GET", "/api/settings");
  const error = h("p", { class: "formerror", role: "alert" }), note = h("div", {});
  const PORTS = { https: "Web page, HLS and DASH (HTTPS)", http: "Web page without encryption (HTTP)", rtsps: "RTSPS", rtsp: "RTSP", rtmps: "RTMPS", rtmp: "RTMP", srt: "SRT (UDP)", webrtc: "WebRTC (UDP)", onvif: "ONVIF, for video management systems", sip: "GB/T 28181 (UDP and TCP)" };
  const g = s.gb28181, platforms = h("div", { class: "field" });
  function addPlatform(p) {
    const q = (n) => el.querySelector(`[name=${n}]`);
    const el = h("div", { class: "target fields" }, field("Name", text("gp_name", p.name)), field("Address", text("gp_host", p.host, { required: true, placeholder: "192.168.1.2" })), field("Port", text("gp_port", p.port ?? 5060, { type: "number", min: 1, max: 65535, required: true })),
      field("Messages over", select("gp_transport", p.transport ?? "udp", { udp: "UDP", tcp: "TCP" })), field("Id of the platform", text("gp_server_id", p.server_id, { required: true, pattern: "[0-9]{20}" })), field("Domain", text("gp_domain", p.domain), "Empty: the first 10 digits of its id."),
      field("Id of this relay there", text("gp_device_id", p.device_id, { required: true, pattern: "[0-9]{20}" })), field("User", text("gp_user", p.user), "Empty: the id of this relay."), field("Password", text("gp_password", p.password, { type: "password", autocomplete: "off" })),
      h("div", { class: "checks wide" }, check("gp_enabled", p.enabled ?? true, "Register with this platform"), check("gp_control", p.control ?? false, "It may move the cameras and speak through them"), check("gp_events", p.events ?? true, "Send it what the cameras report")),
      h("p", { class: "muted small wide" }, "The cameras that it gets, and their ids there. Without an id the relay chooses one. Encrypted cameras are not sent, because GB/T 28181 has no encryption."),
      ...status.cameras.map((c) => { const x = p.channels?.find((y) => y.camera === c.id), line = h("div", { class: "field" }, check("gp_camera", !!x, c.name + (c.security.encrypt ? " (encrypted)" : "")), text("gp_id", x?.id, { "aria-label": `Id of ${c.name}`, pattern: "[0-9]{20}" })); line.camera = c.id; return line; }),
      h("div", { class: "actions wide" }, h("button", { type: "button", class: "plain", onclick: () => el.remove() }, "Remove platform")));
    el.value = () => ({ key: p.key ?? "", name: q("gp_name").value, host: q("gp_host").value, port: Number(q("gp_port").value), transport: q("gp_transport").value, server_id: q("gp_server_id").value, domain: q("gp_domain").value, device_id: q("gp_device_id").value,
      user: q("gp_user").value, password: q("gp_password").value, enabled: q("gp_enabled").checked, control: q("gp_control").checked, events: q("gp_events").checked,
      channels: [...el.children].filter((l) => l.camera && l.querySelector("[name=gp_camera]").checked).map((l) => ({ camera: l.camera, id: l.querySelector("[name=gp_id]").value })) });
    platforms.append(el);
  }
  g.platforms.forEach(addPlatform);
  const form = h("form", { "data-keep": "settings", onsubmit: async (e) => {
    e.preventDefault();
    const f = e.target.elements;
    error.textContent = "";
    await run(async () => {
      try {
        const r = await api("PUT", "/api/settings", { name: f.name.value, public_host: f.public_host.value, http_bind: f.http_bind.value, bind: f.bind.value, ports: Object.fromEntries(Object.keys(PORTS).map((p) => [p, Number(f["port_" + p].value) || 0])),
          discovery: f.discovery.checked, gb28181: { enabled: f.gb_enabled.checked, id: f.gb_id.value, password: f.gb_password.value, media_port: Number(f.gb_media.value), platforms: [...platforms.children].map((e) => e.value()) }, srt_latency_ms: Number(f.latency.value), signing_hours: Number(f.signing.value), certificate_days: Number(f.certificate.value), trusted_roots: f.roots.value, tls_cert: f.tls_cert.value, tls_key: f.tls_key.value, log_level: f.log.value });
        update(note, r.restart ? h("div", { class: "notice" }, "Restart the relay to use the new port or address of the web page.") : []);
      } catch (x) { error.textContent = x.message; throw x; }
    }, "Settings saved")();
  } },
    h("section", { class: "card" }, h("h2", {}, "Relay"), h("div", { class: "fields" }, field("Name", text("name", s.name, { required: true, maxlength: 40 })),
      field("Public host name or address", text("public_host", s.public_host, { placeholder: location.hostname }), "Used in addresses for receivers and in the certificate."))),
    h("section", { class: "card" }, h("h2", {}, "Ports"), h("p", { class: "muted" }, "0 switches a protocol off."), h("div", { class: "fields" }, Object.entries(PORTS).map(([p, label]) => field(label, text("port_" + p, s.ports[p], { type: "number", min: 0, max: 65535, required: true }))),
      field("Listen on address", text("bind", s.bind, { placeholder: "All" }), "For all ports except HTTP."), field("Listen on address for HTTP", text("http_bind", s.http_bind), "127.0.0.1 is this computer only. From elsewhere, HTTP only serves cameras without encryption."),
      field("SRT latency (ms)", text("latency", s.srt_latency_ms, { type: "number", min: 20, max: 10000, required: true }), "About four times the round trip time of the slowest receiver.")),
      check("discovery", s.discovery, "Can be found when programs search the network for ONVIF cameras"),
      h("p", { class: "muted small" }, "ONVIF without encryption: names, events and movements can be read in the network, but not the passwords. The video of encrypted cameras stays encrypted. If all your systems know HTTPS, switch it off: ONVIF is on the HTTPS port as well.")),
    h("section", { class: "card" }, h("div", { class: "head" }, h("h2", { class: "grow" }, "GB/T 28181"), h("button", { type: "button", onclick: () => addPlatform({}) }, "Add platform")),
      check("gb_enabled", g.enabled, "Cameras and recorders can register with this relay, and the relay with platforms"),
      h("div", { class: "fields" }, field("Id of this relay", text("gb_id", g.id, { required: true, pattern: "[0-9]{20}" }), "20 digits. The first 10 are the domain."), field("Password for cameras", text("gb_password", g.password)),
        field("Video ports from", text("gb_media", g.media_port, { type: "number", min: 1024, max: 65035, required: true }), "500 ports, UDP and TCP. GB/T 28181 has no encryption between the camera and the relay.")),
      status.gb28181.platforms.map((p) => h("p", {}, `${p.name}: ${p.state === "registered" ? "registered" : p.error || "connecting"}`)), platforms),
    h("section", { class: "card" }, h("h2", {}, "Keys and certificates"), h("div", { class: "fields" }, field("Change the signing key every (hours)", text("signing", s.signing_hours, { type: "number", min: 0, max: 8784, required: true }), "0: only by hand."),
      field("Change the server certificate every (days)", text("certificate", s.certificate_days, { type: "number", min: 1, max: 360, required: true })),
      field("Trusted certificates (PEM)", h("textarea", { name: "roots", value: s.trusted_roots }), "Root certificates of other relays, of signing cameras and of servers, in addition to those of the operating system.", true),
      field("Own server certificate (PEM)", h("textarea", { name: "tls_cert", value: s.tls_cert }), "Optional, with its intermediate certificates. Leave empty to use the one of this relay."), field("Its private key (PEM)", h("textarea", { name: "tls_key", value: s.tls_key }), "It is stored encrypted."))),
    h("section", { class: "card" }, h("h2", {}, "Log"), h("div", { class: "fields" }, field("Detail", select("log", s.log_level, { error: "Errors", warn: "Warnings", info: "Normal", debug: "Detailed" })))),
    note, error, h("div", { class: "actions" }, h("button", { class: "primary" }, "Save settings")));
  const password = h("form", { class: "card", "data-keep": "password", onsubmit: async (e) => {
    e.preventDefault();
    const f = e.target;
    await run(async () => { await api("POST", "/api/password", { old: f.elements.old.value, new: f.elements.new.value }); f.reset(); }, "Password changed. Other sessions were signed out")();
  } }, h("h2", {}, "Password"), h("div", { class: "fields" }, field("Current password", h("input", { type: "password", name: "old", required: true, autocomplete: "current-password" })),
    field("New password", h("input", { type: "password", name: "new", required: true, minlength: 10, autocomplete: "new-password" }), "At least 10 characters.")), h("div", { class: "actions" }, h("button", {}, "Change password")));
  return { title: "Settings", refresh: () => update(app, frame(h("h1", {}, "Settings"), form, password)) };
}

// ---------------------------------------------------------------- log

async function log() {
  let level = "all";
  const self = { title: "Log", async refresh() {
    const list = await api("GET", "/api/log").catch(() => null);
    if (!list) return;
    const shown = list.filter((e) => level === "all" || e.level === "WARN" || e.level === "ERROR").reverse();
    update(app, frame(lostNotice(), h("div", { class: "head" }, h("h1", { class: "grow" }, "Log"), h("select", { "aria-label": "Filter", "data-keep": "filter", onchange: (e) => { level = e.target.value; self.refresh(); } }, h("option", { value: "all" }, "Everything"), h("option", { value: "warn" }, "Warnings and errors"))),
      h("section", { class: "card" }, shown.length ? h("pre", { class: "log", tabindex: "0" }, shown.map((e) => `${clock(e.ms)}  ${e.level.padEnd(5)}  ${e.tag.padEnd(9)}  ${e.text}`).join("\n")) : h("p", { class: "muted" }, "No entries."))));
  } };
  return self;
}

route();
