// Small helpers to build the page. Everything is inserted as text, never as HTML.
const SVG = "http://www.w3.org/2000/svg";
const svgTags = new Set(["svg", "path", "circle", "line", "text", "g"]);

export function h(tag, props, ...children) {
  const el = svgTags.has(tag) ? document.createElementNS(SVG, tag) : document.createElement(tag);
  el.handlers = {};
  for (const [k, v] of Object.entries(props ?? {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) listen(el, k.slice(2), v);
    else if (k === "value" || k === "checked") { el[k] = v; if (k === "value" && tag === "option") el.setAttribute(k, v); }
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat(9).filter((c) => c != null && c !== false).map((c) => (c instanceof Node ? c : String(c))));
  return el;
}

function listen(el, type, fn) {
  if (!el.handlers[type]) el.addEventListener(type, (e) => el.handlers[type]?.(e));
  el.handlers[type] = fn;
}

// Changes `old` into `now`, reusing its elements: focus, selection and scrolling survive updates.
function morph(old, now) {
  if (old.nodeType !== now.nodeType || old.nodeName !== now.nodeName || old.dataset?.keep !== now.dataset?.keep) return old.replaceWith(now);
  if (old.nodeType === Node.TEXT_NODE) { if (old.data !== now.data) old.data = now.data; return; }
  if (old.dataset?.keep) return;
  for (const { name } of [...old.attributes]) if (!now.hasAttribute(name) && name !== "open") old.removeAttribute(name);
  for (const { name, value } of [...now.attributes]) if (old.getAttribute(name) !== value) old.setAttribute(name, value);
  for (const type of Object.keys(old.handlers ?? {})) if (!now.handlers?.[type]) delete old.handlers[type];
  for (const [type, fn] of Object.entries(now.handlers ?? {})) listen(old, type, fn);
  update(old, [...now.childNodes]);
}

export function update(parent, nodes) {
  nodes = [nodes].flat(9).filter((n) => n != null && n !== false).map((n) => (n instanceof Node ? n : document.createTextNode(String(n))));
  const old = [...parent.childNodes];
  nodes.forEach((n, i) => (i < old.length ? morph(old[i], n) : parent.append(n)));
  old.slice(nodes.length).forEach((n) => n.remove());
}

const ICONS = {
  good: "M7 0a7 7 0 1 0 0 14A7 7 0 0 0 7 0zM6 10.200 3 7.300l1.100-1.100L6 8l4-4.100L11.100 5z",
  warn: "M7 .8 0 13.300h14zM6.300 5h1.400v4.300H6.300zm0 5.300h1.400v1.400H6.300z",
  bad: "M7 0a7 7 0 1 0 0 14A7 7 0 0 0 7 0zm3.300 9.200-1.100 1.100L7 8.100l-2.200 2.200-1.100-1.100L5.900 7 3.700 4.800l1.100-1.100L7 5.900l2.200-2.200 1.100 1.100L8.100 7z",
  off: "M7 0a7 7 0 1 0 0 14A7 7 0 0 0 7 0zm0 1.500a5.500 5.500 0 1 1 0 11 5.500 5.500 0 0 1 0-11z",
};
export const icon = (level) => h("svg", { viewBox: "0 0 14 14", class: level, "aria-hidden": "true" },
  h("path", { d: ICONS[level === "serious" ? "warn" : level], fill: "currentColor", "fill-rule": "evenodd" }));
export const state = (level, text) => h("span", { class: "state" }, icon(level), text);

let toastTimer;
export function toast(text) {
  document.querySelector(".toast")?.remove();
  document.body.append(h("div", { class: "toast", role: "status" }, text));
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => document.querySelector(".toast")?.remove(), 4000);
}

export function confirmDialog(title, text, action, danger) {
  return new Promise((done) => {
    const d = h("dialog", { "aria-label": title, onclose: () => { done(d.returnValue === "yes"); d.remove(); } },
      h("form", { method: "dialog" }, h("h2", {}, title), h("p", {}, text),
        h("div", { class: "actions" }, h("button", { value: "yes", class: danger ? "danger" : "primary" }, action), h("button", { value: "no" }, "Cancel"))));
    d.querySelectorAll("button").forEach((b, i) => b.setAttribute("value", i ? "no" : "yes"));
    document.body.append(d);
    d.showModal();
  });
}
