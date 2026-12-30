import { h, update } from "./dom.js";

const time = (ms) => new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });

function ticks(max) {
  if (max <= 0) return [0, 1];
  const raw = max / 4, power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((f) => f * power).find((s) => s >= raw);
  return Array.from({ length: Math.ceil(max / step) + 1 }, (_, i) => i * step);
}

// Line chart over time with a crosshair, a legend for two series and a table.
//   series: [{ name, values }], t: times in ms
export class Chart {
  constructor(title, format) {
    this.format = format;
    this.tip = h("div", { class: "tip", hidden: true });
    this.svg = h("svg", { role: "img", tabindex: "0", "aria-label": title,
      onpointermove: (e) => this.point(e.clientX), onpointerleave: () => this.point(null), onblur: () => this.point(null),
      onfocus: () => this.select(this.t?.length - 1),
      onkeydown: (e) => { const d = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (d) { e.preventDefault(); this.select((this.index ?? this.t.length) + d); } } });
    this.legend = h("div", { class: "legend" });
    this.table = h("div", { class: "scroll" });
    this.el = h("section", { class: "card", "data-keep": title }, h("div", { class: "head" }, h("h2", { class: "grow" }, title), this.legend),
      h("div", { class: "chart" }, this.svg, this.tip), h("details", { ontoggle: () => this.fillTable() }, h("summary", {}, "Show as table"), this.table));
    new ResizeObserver(() => this.draw()).observe(this.svg);
  }

  set(t, series) {
    this.t = t;
    this.series = series;
    update(this.legend, series.length > 1 ? series.map((s, i) => h("span", {}, h("span", { class: `key k${i + 1}` }), s.name)) : []);
    this.draw();
    this.fillTable();
  }

  fillTable() {
    if (!this.table.parentElement.open || !this.t) return;
    const every = Math.max(1, Math.ceil(this.t.length / 60));
    const rows = this.t.map((_, i) => i).filter((i) => (this.t.length - 1 - i) % every === 0).reverse();
    update(this.table, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Time"), this.series.map((s) => h("th", { class: "num" }, s.name)))),
      h("tbody", {}, rows.map((i) => h("tr", {}, h("td", {}, time(this.t[i])), this.series.map((s) => h("td", { class: "num" }, this.format(s.values[i]))))))));
  }

  draw() {
    const W = this.svg.clientWidth, H = 200, n = this.t?.length ?? 0;
    if (!W) return;
    this.svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    if (n < 2) return update(this.svg, h("text", { x: W / 2, y: H / 2, class: "axis", "text-anchor": "middle" }, "Data appears after a few seconds"));
    const y = ticks(Math.max(...this.series.flatMap((s) => s.values)) * 1.05), top = y.at(-1);
    const L = 70, R = 12, T = 8, B = 24;
    this.x = (i) => L + ((this.t[i] - this.t[0]) / (this.t[n - 1] - this.t[0])) * (W - L - R);
    this.y = (v) => T + (1 - v / top) * (H - T - B);
    const out = y.map((v) => [h("line", { class: "grid", x1: L, x2: W - R, y1: this.y(v), y2: this.y(v) }),
      h("text", { class: "axis", x: L - 10, y: this.y(v) + 4, "text-anchor": "end" }, this.format(v))]);
    for (const [i, anchor] of [[0, "start"], [Math.floor(n / 2), "middle"], [n - 1, "end"]])
      out.push(h("text", { class: "axis", x: this.x(i), y: H - 5, "text-anchor": anchor }, time(this.t[i])));
    this.series.forEach((s, k) => {
      const line = s.values.map((v, i) => `${i ? "L" : "M"}${this.x(i).toFixed(1)} ${this.y(v).toFixed(1)}`).join("");
      if (this.series.length === 1) out.push(h("path", { class: "area s1", d: `${line}L${this.x(n - 1)} ${this.y(0)}L${this.x(0)} ${this.y(0)}Z` }));
      out.push(h("path", { class: `s${k + 1}`, d: line }));
    });
    this.cross = h("g", {});
    out.push(this.cross);
    this.svg.replaceChildren(...out.flat());
    if (this.index != null) this.select(this.index);
  }

  point(clientX) {
    if (clientX == null || (this.t?.length ?? 0) < 2) { this.index = null; this.cross?.replaceChildren(); this.tip.hidden = true; return; }
    const x = clientX - this.svg.getBoundingClientRect().left;
    let best = 0;
    for (let i = 1; i < this.t.length; ++i) if (Math.abs(this.x(i) - x) < Math.abs(this.x(best) - x)) best = i;
    this.select(best);
  }

  select(i) {
    const n = this.t?.length ?? 0;
    if (n < 2) return;
    this.index = i = Math.max(0, Math.min(n - 1, i));
    const x = this.x(i);
    this.cross.replaceChildren(h("line", { class: "cross", x1: x, x2: x, y1: 8, y2: 176 }), ...this.series.map((s, k) => h("circle", { class: `s${k + 1}`, r: 5, cx: x, cy: this.y(s.values[i]) })));
    update(this.tip, [h("div", { class: "muted" }, time(this.t[i])),
      this.series.map((s, k) => h("div", {}, h("span", { class: `key k${k + 1}` }), h("strong", {}, this.format(s.values[i])), h("span", { class: "muted" }, s.name)))]);
    this.tip.hidden = false;
    const w = this.tip.offsetWidth;
    this.tip.style.left = `${x + 14 + w > this.svg.clientWidth ? x - w - 14 : x + 14}px`;
  }
}
