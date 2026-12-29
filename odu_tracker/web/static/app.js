/* ================================================================
   ODU TRACKER · UI v3 , vanilla JS, no dependencies
   charts: bar / line / area / donut (+ toast, theme, live pollers)
   ================================================================ */
"use strict";

/* ---------------------------------------------------------------- utils */
const $  = (s, r) => (r || document).querySelector(s);
const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));

const fmtGB    = mb => mb == null ? "…" : (mb / 1024).toFixed(mb >= 10240 ? 1 : 2) + " GB";
const fmtG     = g  => g == null ? "…" : (+g >= 100 ? (+g).toFixed(1) : (+g).toFixed(2)) + " GB";
const fmtMbp   = v  => (+v || 0) >= 100 ? (+v).toFixed(0) : (+v || 0).toFixed(2);
const fmtT     = ts => ts ? new Date(ts * 1000).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"}) : "…";
const fmtDT    = ts => ts ? new Date(ts * 1000).toLocaleString([], {day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit"}) : "…";
const ago      = ts => {
  if (!ts) return "never";
  const s = Date.now() / 1000 - ts;
  if (s < 60) return `${s | 0}s ago`;
  if (s < 3600) return `${(s / 60) | 0}m ago`;
  if (s < 86400) return `${(s / 3600) | 0}h ago`;
  return `${(s / 86400) | 0}d ago`;
};

let toastTmr = null;
function toast(msg, ms = 3500) {
  const el = $("#toast");
  el.textContent = msg;
  el.style.display = "block";
  clearTimeout(toastTmr);
  toastTmr = setTimeout(() => el.style.display = "none", ms);
}

async function api(path, opts) {
  const r = await fetch(path, Object.assign({headers: {"Content-Type": "application/json"}}, opts));
  if (r.status === 401) { showAuth(); throw new Error("signed out"); }
  let body = null;
  try { body = await r.json(); } catch { /* no body */ }
  if (!r.ok) {
    if (r.status === 426 && body && body.error === "update_required") {
      if (typeof showUpdate === "function") showUpdate(body.update);
    }
    // the ₦2,500 gate: any data route refusing with paid_required flips
    // the UI back to the paywall (e.g. licence lost after a reinstall).
    // body.trial tells the paywall whether a window just ran out.
    if (r.status === 403 && body && body.error === "paid_required") showPaywall(body.trial);
    throw Object.assign(new Error((body && body.error) || `HTTP ${r.status}`), {status: r.status, body});
  }
  return body;
}

let deferredInstallPrompt = null;

async function registerPwa() {
  if (!("serviceWorker" in navigator)) return;
  try {
    await navigator.serviceWorker.register("/sw.js");
  } catch (err) {
    console.warn("Service worker registration failed:", err);
  }
}

function initPwaInstall() {
  const installBtn = document.getElementById("installPwaBtn");
  if (!installBtn) return;

  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    deferredInstallPrompt = event;
    installBtn.hidden = false;
  });

  installBtn.addEventListener("click", async () => {
    if (!deferredInstallPrompt) return;
    deferredInstallPrompt.prompt();
    await deferredInstallPrompt.userChoice;
    deferredInstallPrompt = null;
    installBtn.hidden = true;
  });
}

/* ---------------------------------------------------------------- theme */
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  $("#themeLabel").textContent = t === "dark" ? "Dark" : "Light";
  $("#themeIco").innerHTML = t === "dark"
    ? '<path d="M20 14A8.5 8.5 0 0 1 10 4a8.5 8.5 0 1 0 10 10z"/>'
    : '<circle cx="12" cy="12" r="4.4"/><path d="M12 2.5v2.2M12 19.3v2.2M2.5 12h2.2M19.3 12h2.2M5.2 5.2l1.6 1.6M17.2 17.2l1.6 1.6M18.8 5.2l-1.6 1.6M6.8 17.2l-1.6 1.6"/>';
  localStorage.setItem("odu.theme", t);
}
function initTheme() {
  const saved = localStorage.getItem("odu.theme");
  applyTheme(saved || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
  $("#themeBtn").onclick = () =>
    applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
}

function initOfflineState() {
  const syncStatus = () => {
    const online = navigator.onLine;
    const connDot = document.getElementById("connDot");
    const connText = document.getElementById("connText");
    if (!connDot || !connText) return;
    connDot.className = online ? "dot on" : "dot warn";
    connText.textContent = online ? "router connected" : "offline, waiting for network";
    if (!online) toast("Offline, the dashboard is waiting for the local ODU network.", 3000);
  };
  window.addEventListener("online", syncStatus);
  window.addEventListener("offline", syncStatus);
  syncStatus();
}

/* ---------------------------------------------------------------- charts
   chart(boxElement, cfg)
   cfg: {type:"bar"|"line"|"area"|"donut", series:[{ts,v}]
         parts:[{label,value}], color, fill, unit, height, fmt}
   ---------------------------------------------------------------- */
const tip = () => $("#chartTip");

/* Tooltip pinned close to the cursor (design revamp 2026-10-30).
   .chart-tip is position:fixed, so left/top are viewport coordinates 
   exactly where the pointer is. Flipped inside the chart near its right
   edge, clamped so it never leaves the screen. */
function showTip(evt, box, html) {
  const t = tip();
  t.innerHTML = html;
  t.style.display = "block";
  const r = box.getBoundingClientRect();
  const w = t.offsetWidth, h = t.offsetHeight;
  let x = evt.clientX + 16;
  if (x + w > r.right - 4) x = evt.clientX - 16 - w;   // flip near the edge
  x = Math.max(r.left + 4, Math.min(x, r.right - w - 4));
  let y = evt.clientY - h / 2;
  y = Math.max(6, Math.min(y, innerHeight - h - 6));
  t.style.left = x + "px";
  t.style.top = y + "px";
}
function hideTip() { tip().style.display = "none"; }

function niceMax(v) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

/* ---------- axis + hover-readout helpers (design revamp) ---------- */
/* compact axis scale: "0.6 GB" reads better as "600 MB", 12.4 GB as "12 GB" */
function axisFmt(v, unit) {
  if (unit === "GB") return v >= 1 ? v.toFixed(v >= 10 ? 0 : 1) + " GB"
                                    : (v * 1000).toFixed(0) + " MB";
  if (unit === "Mbps") return v.toFixed(v >= 10 ? 0 : 1);
  return v.toFixed(v >= 10 ? 0 : 2) + (unit ? " " + unit : "");
}
const hhmm = t => new Date(t * 1000).toLocaleTimeString(
  [], {hour: "2-digit", minute: "2-digit", hour12: false});
const hhmmss = t => new Date(t * 1000).toLocaleTimeString(
  [], {hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false});
const dayKey = t => new Date(t * 1000).toLocaleDateString(
  [], {weekday: "short", day: "numeric", month: "short"});

/* rounded-top bar path (base stays square on the axis) */
function topRound(x, y, w, h, r) {
  r = Math.max(0, Math.min(r, w / 2, h));
  return `M${x} ${y + h} V${y + r} Q${x} ${y} ${x + r} ${y} H${x + w - r} ` +
         `Q${x + w} ${y} ${x + w} ${y + r} V${y + h} Z`;
}

/* smooth (Catmull-Rom → bezier) curve, control points clamped so the
   line can't overshoot the plot box */
function smoothD(pts, top, bot) {
  const cy = v => Math.max(top, Math.min(bot, v));
  if (pts.length < 3)
    return "M" + pts.map(p => `${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" L");
  let d = `M${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i - 1] || pts[i], p1 = pts[i], p2 = pts[i + 1], p3 = pts[i + 2] || p2;
    const c1x = p1[0] + (p2[0] - p0[0]) / 6, c1y = cy(p1[1] + (p2[1] - p0[1]) / 6);
    const c2x = p2[0] - (p3[0] - p1[0]) / 6, c2y = cy(p2[1] - (p3[1] - p1[1]) / 6);
    d += ` C${c1x.toFixed(1)} ${c1y.toFixed(1)},${c2x.toFixed(1)} ${c2y.toFixed(1)},` +
         `${p2[0].toFixed(1)} ${p2[1].toFixed(1)}`;
  }
  return d;
}

/* Rich hover readout pinned beside the cursor: data spent in this bucket,
   a share-of-window gauge, and the DAY's total usage, the 2026-10-30 ask
   ("show usage of the day close to the cursor"). Hidden for month bars,
   where the bucket already IS the day. */
function hoverReadout(p, i, s, o) {
  const isRate = o.isRate;
  const pct = isRate ? (o.max ? p.v / o.max * 100 : 0)
                     : (o.total ? p.v / o.total * 100 : 0);
  let range = p.label || "";
  if (p.ts) {
    const span = (i + 1 < s.length && s[i + 1].ts) ? s[i + 1].ts - p.ts : 0;
    if (isRate || span <= 0) range = p.label || hhmmss(p.ts);
    else if (span >= 86400 * 0.9) range = p.label;
    else range = `${hhmm(p.ts)} – ${hhmm(p.ts + span)}`;
  }
  let big = o.fmt(p.v);
  if (!/[a-z]/i.test(big) && o.unit) big += " " + o.unit;  // rate fmt has no unit
  const dayTot = !isRate && p.ts ? (o.dayMap.get(dayKey(p.ts)) || 0) : 0;
  return `<div class="tt-h"><b>${big}</b><span>${esc(String(range))}</span></div>` +
         `<div class="tt-track"><i style="width:${Math.min(100, Math.max(2, pct)).toFixed(1)}%"></i></div>` +
         (isRate
           ? `<div class="tt-sub">${pct.toFixed(0)}% of ${o.fmt(o.max)} ${o.unit} peak` +
             ` · avg ${o.fmt(o.avg)} ${o.unit}</div>`
           : `<div class="tt-sub">${pct.toFixed(1)}% of ${o.fmt(o.total)} in this window</div>` +
             (dayTot > p.v * 1.001 + 1e-9
               ? `<div class="tt-row"><span>📅 ${dayKey(p.ts)}</span>` +
                 `<b>${o.fmt(dayTot)} spent</b></div>`
               : ""));
}

function chart(box, cfg) {
  box.innerHTML = "";
  hideTip();
  const H = cfg.height || 200, W = 760;
  const NS = "http://www.w3.org/2000/svg";
  const el = (n, at) => {
    const e = document.createElementNS(NS, n);
    for (const k in at) e.setAttribute(k, at[k]);
    return e;
  };
  const uid = "g" + (chart.uid = (chart.uid || 0) + 1);
  if (cfg.type === "donut") { donut(box, cfg, NS, el, uid); return; }
  const col = cfg.color || (cfg.type === "bar" ? "#ffb632" : "#6fa7ff");

  const series = (cfg.series || []).map(p => ({...p, v: Math.max(0, +p.v || 0)}));
  if (!series.length) {
    box.innerHTML = '<div class="empty">no data yet, the poller is filling samples</div>';
    return;
  }
  /* entrance animation only when the chart's SHAPE changes (type / point
     count / height), steady live polling must not re-bounce it */
  const sig = cfg.type + ":" + series.length + ":" + H;
  const anim = box._sig !== sig;
  box._sig = sig;

  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  box.appendChild(svg);
  const defs = el("defs", {});
  defs.innerHTML =
    `<linearGradient id="${uid}b" x1="0" y1="0" x2="0" y2="1">
       <stop offset="0" stop-color="${col}" stop-opacity=".95"/>
       <stop offset="1" stop-color="${col}" stop-opacity=".28"/>
     </linearGradient>
     <filter id="${uid}f" x="-10%" y="-50%" width="120%" height="200%">
       <feGaussianBlur stdDeviation="3.5"/>
     </filter>`;
  svg.appendChild(defs);

  const n = series.length;
  const padL = 50, padR = 12, padT = 16, padB = 26;
  const iw = W - padL - padR, ih = H - padT - padB;
  const maxV = Math.max(...series.map(p => p.v));
  const max = niceMax(maxV * 1.15) || 1;
  const total = series.reduce((a, p) => a + p.v, 0);
  const isRate = cfg.unit === "Mbps";
  const dayMap = new Map();
  if (!isRate) series.forEach(p => {
    if (p.ts) { const k = dayKey(p.ts); dayMap.set(k, (dayMap.get(k) || 0) + p.v); }
  });
  const ro = {fmt: cfg.fmt || (v => v.toFixed(2) + " " + (cfg.unit || "")),
              unit: cfg.unit || "", total, max: maxV,
              avg: total / n, dayMap, isRate};
  const ai = series.findIndex(p => p.v === maxV);

  // grid + compact y labels + a firmer baseline
  for (let i = 0; i <= 4; i++) {
    const y = padT + ih - ih * i / 4;
    svg.appendChild(el("line", {x1: padL, x2: W - padR, y1: y, y2: y,
      stroke: "var(--grid-line)", "stroke-width": 1}));
    const t = el("text", {x: padL - 8, y: y + 3.5, "text-anchor": "end",
      fill: "var(--faint)", "font-size": 10});
    t.textContent = axisFmt(max * i / 4, cfg.unit);
    svg.appendChild(t);
  }
  svg.appendChild(el("line", {x1: padL, x2: W - padR, y1: padT + ih, y2: padT + ih,
    stroke: "var(--line2)", "stroke-width": 1}));
  const xlabels = [];
  const xLabel = (i, txt) => {
    const x = padL + iw * (i + .5) / n;
    const e = el("text", {x, y: H - 8, "text-anchor": "middle",
      fill: "var(--faint)", "font-size": 10, class: "xlab"});
    e.textContent = txt;
    svg.appendChild(e);
    xlabels[i] = e;
  };

  let band = null, peakEl = null;
  let marks = [];                                   // paths (bars) or pts (line)
  if (cfg.type === "bar") {
    const gap = iw / n;
    const bw = Math.min(44, Math.max(3, gap * 0.6));
    band = el("rect", {class: "cbnd", x: padL, y: padT, width: gap, height: ih, rx: 7});
    band.style.opacity = 0;
    svg.appendChild(band);
    marks = series.map((p, i) => {
      const h = Math.max(2, ih * p.v / max);
      const x = padL + gap * i + (gap - bw) / 2, y = padT + ih - h;
      const r = el("path", {d: topRound(x, y, bw, h, Math.min(7, bw / 2.6)),
                            fill: `url(#${uid}b)`, class: "cbar"});
      if (anim) r.style.animation = `barIn .5s cubic-bezier(.2,.8,.25,1) ${i * 16}ms both`;
      svg.appendChild(r);
      if (n <= 14 || i % Math.ceil(n / 9) === 0) xLabel(i, p.label);
      return r;
    });
  } else {                                         // line / area
    const pts = series.map((p, i) => [padL + iw * (n === 1 ? .5 : i / (n - 1)),
                                      padT + ih - Math.max(1, ih * p.v / max)]);
    const d = smoothD(pts, padT, padT + ih);
    if (cfg.type === "area") {
      const area = d + ` L${pts[n - 1][0].toFixed(1)} ${padT + ih} ` +
                         `L${pts[0][0].toFixed(1)} ${padT + ih} Z`;
      const ar = el("path", {d: area, fill: `url(#${uid}b)`, stroke: "none"});
      if (anim) ar.style.animation = "fadeIn .5s .1s ease-out both";
      svg.appendChild(ar);
    }
    const glow = el("path", {d, fill: "none", stroke: col, "stroke-width": 7,
      filter: `url(#${uid}f)`, class: "cglow"});
    svg.appendChild(glow);
    const line = el("path", {d, fill: "none", stroke: col, "stroke-width": 2.6,
      "stroke-linecap": "round", "stroke-linejoin": "round", class: "cline"});
    svg.appendChild(line);
    /* draw-in via pure CSS animation, NO rAF/inline-offset trickery: the
       resting state is offset 0 (fully drawn), the keyframe only animates
       FROM the full offset. If the animation never runs (background tab,
       headless, whatever) the line is simply already there. */
    if (anim && line.getTotalLength) {
      const L = Math.ceil(line.getTotalLength()) + 2;
      line.style.strokeDasharray = L;
      line.style.setProperty("--ld", L);
      line.classList.add("drawin");
      glow.classList.add("fadein");
    }
    if (n <= 40) pts.forEach(p => svg.appendChild(
      el("circle", {cx: p[0], cy: p[1], r: 2.8, fill: "var(--panel)",
                    stroke: col, "stroke-width": 1.6})));
    // peak marker (detail ask: max is readable at a glance)
    if (n >= 4 && ai >= 0 && maxV > 0) {
      peakEl = el("text", {class: "cpeak", "text-anchor": "middle",
        x: Math.max(padL + 24, Math.min(W - padR - 24, pts[ai][0])),
        y: Math.max(padT + 10, pts[ai][1] - 11)});
      let pk = ro.fmt(maxV);
      if (!/[a-z]/i.test(pk) && ro.unit) pk += " " + ro.unit;
      peakEl.textContent = "▲ peak " + pk;
      svg.appendChild(peakEl);
    }
    marks = pts;
    const step = Math.max(1, Math.ceil(n / 8));
    series.forEach((p, i) => { if (i % step === 0 || i === n - 1) xLabel(i, p.label); });
  }

  /* hover furniture: column crosshair → value guide → glowing point → pill */
  const guide = el("line", {class: "cxg", x1: padL});
  const halo = el("circle", {class: "chal", r: 11, fill: col});
  const hdot = el("circle", {class: "cdot", r: 5.5, fill: "var(--panel)",
                             stroke: col, "stroke-width": 2.4});
  const cross = el("line", {class: "cxh", y1: padT, y2: padT + ih});
  const pill = el("text", {class: "cvp", "text-anchor": "middle"});
  const furniture = [cross, guide, halo, hdot, pill];
  furniture.forEach(e => { e.style.opacity = 0; svg.appendChild(e); });

  const ov = el("rect", {x: padL, y: padT, width: iw, height: ih, fill: "transparent"});
  ov.style.cursor = "crosshair";
  svg.appendChild(ov);

  let cur = -1;
  const clear = () => {
    if (cur < 0) return;
    cur = -1;
    furniture.forEach(e => e.style.opacity = 0);
    if (band) band.style.opacity = 0;
    if (peakEl) peakEl.style.opacity = 1;
    marks.forEach(m => { if (m.style) m.style.opacity = 1; });
    xlabels.forEach(l => l && l.classList.remove("xhot"));
    hideTip();
  };
  ov.addEventListener("mouseleave", clear);
  ov.addEventListener("mousemove", e => {
    const sr = svg.getBoundingClientRect();
    const vx = (e.clientX - sr.left) / (sr.width || 1) * W;
    let i = cfg.type === "bar" ? Math.floor((vx - padL) / (iw / n))
                               : (n === 1 ? 0 : Math.round((vx - padL) / iw * (n - 1)));
    i = Math.max(0, Math.min(n - 1, i));
    if (i !== cur) {
      cur = i;
      const p = series[i];
      let mx, my;
      if (cfg.type === "bar") {
        const gap = iw / n;
        band.setAttribute("x", padL + gap * i);
        band.style.opacity = 1;
        mx = padL + gap * i + gap / 2;
        my = padT + ih - Math.max(2, ih * p.v / max);
        marks.forEach((m, k) => m.style.opacity = k === i ? 1 : .4);
      } else {
        mx = marks[i][0];
        my = marks[i][1];
        if (peakEl) peakEl.style.opacity = i === ai ? 0 : 1;
      }
      cross.setAttribute("x1", mx); cross.setAttribute("x2", mx);
      cross.style.opacity = .55;
      guide.setAttribute("x2", mx); guide.setAttribute("y1", my); guide.setAttribute("y2", my);
      guide.style.opacity = .4;
      halo.setAttribute("cx", mx); halo.setAttribute("cy", my);
      halo.style.opacity = .16;
      hdot.setAttribute("cx", mx); hdot.setAttribute("cy", my);
      hdot.style.opacity = 1;
      pill.setAttribute("x", mx); pill.setAttribute("y", Math.max(padT + 9, my - 13));
      pill.textContent = ro.fmt(p.v);
      pill.style.opacity = 1;
      /* highlight the nearest DRAWN x-label (and unstick the previous one) */
      xlabels.forEach(l => l && l.classList.remove("xhot"));
      let best = -1, bd = Infinity;
      xlabels.forEach((l, j) => {
        if (l && Math.abs(j - i) < bd) { bd = Math.abs(j - i); best = j; }
      });
      if (best >= 0) xlabels[best].classList.add("xhot");
    }
    showTip(e, box, hoverReadout(series[i], i, series, ro));
  });
}

function donut(box, cfg, NS, el, uid) {
  const parts = (cfg.parts || []).filter(p => p.value > 0);
  if (!parts.length) {
    box.innerHTML = '<div class="empty">no usage yet in this window</div>';
    return;
  }
  const total = parts.reduce((a, p) => a + p.value, 0);
  const H = cfg.height || 200, R = 64, cx = 110, cy = H / 2, C = 2 * Math.PI * R;
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${cx * 2 + 330} ${H}`);
  svg.setAttribute("width", "100%");
  svg.setAttribute("class", "dsvg");
  box.appendChild(svg);
  const colors = ["var(--accent)", "#6fa7ff", "#3fd68e", "#b18cff", "#ff7b72"];
  const fmt = cfg.fmt || (v => v.toFixed(1) + " " + (cfg.unit || ""));
  const baseCap = cfg.center || "total";
  const center = el("text", {x: cx, y: cy - 2, "text-anchor": "middle",
    fill: "var(--text)", "font-size": 20, "font-weight": 700});
  const cl = el("text", {x: cx, y: cy + 16, "text-anchor": "middle",
    fill: "var(--faint)", "font-size": 10});
  center.textContent = fmt(total);
  cl.textContent = baseCap;

  let off = 0;
  parts.forEach((p, i) => {
    const frac = p.value / total;
    const ring = el("circle", {cx, cy, r: R, fill: "none",
      stroke: colors[i % colors.length], "stroke-width": 21,
      "stroke-dasharray": `${Math.max(0.5, frac * C - 2)} ${C}`,
      "stroke-dashoffset": -off + C / 4, "stroke-linecap": "butt", class: "dseg"});
    const pct = (frac * 100).toFixed(1);
    const html = `<div class="tt-h"><b>${pct}%</b><span>${esc(p.label)}</span></div>` +
      `<div class="tt-track"><i style="width:${Math.min(100, Math.max(2, frac * 100)).toFixed(1)}%"></i></div>` +
      `<div class="tt-sub">${fmt(p.value)} of ${fmt(total)} ${baseCap}</div>`;
    ring.addEventListener("mouseenter", e => {
      svg.classList.add("dim"); ring.classList.add("on");
      center.textContent = fmt(p.value);      // readout swaps to the hovered slice
      cl.textContent = p.label;
      showTip(e, box, html);
    });
    ring.addEventListener("mousemove", e => showTip(e, box, html));
    ring.addEventListener("mouseleave", () => {
      svg.classList.remove("dim"); ring.classList.remove("on");
      center.textContent = fmt(total); cl.textContent = baseCap;
      hideTip();
    });
    svg.appendChild(ring);
    off += frac * C;
  });
  svg.appendChild(center);
  svg.appendChild(cl);
  // legend
  let ly = cy - parts.length * 11 + 22;
  parts.forEach((p, i) => {
    const col = colors[i % colors.length];
    svg.appendChild(el("rect", {x: 262, y: ly - 8, width: 11, height: 11, rx: 3, fill: col}));
    const t = el("text", {x: 282, y: ly + 1, fill: "var(--text)", "font-size": 12.5});
    t.textContent = p.label;
    const v = el("text", {x: cx * 2 + 318, y: ly + 1, fill: "var(--faint)",
      "font-size": 12, "text-anchor": "end"});
    v.textContent = fmt(p.value);
    svg.appendChild(t); svg.appendChild(v);
    ly += 23;
  });
}

/* leaderboard (horizontal HTML bars) for per-device activity */
function leaderboard(box, rows, valFmt) {
  if (!rows.length) { box.innerHTML = '<div class="empty">no activity recorded yet</div>'; return; }
  const max = Math.max(...rows.map(r => r.value), 1);
  box.innerHTML = rows.map(r =>
    `<div class="row"><div class="nm">${esc(r.name)}<small>${esc(r.sub || "")}</small></div>` +
    `<div class="bar-track"><div class="bar-fill" style="width:${(r.value / max * 100).toFixed(1)}%"></div></div>` +
    `<div class="val">${valFmt(r.value)}</div></div>`).join("");
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/* ---------------------------------------------------------------- state */
const S = {
  usageType: localStorage.getItem("odu.usageType") || "bar",
  ratesType: localStorage.getItem("odu.ratesType") || "area",
  usageHours: 24, ratesMinutes: 30,
  lastStatus: null, devices: [],
  tmrs: {},
  feat: {zlt: true, vouchers: true, portal: true},   // router capabilities
  routerKind: "",
};

/* ---------------------------------------------------------------- auth */
function showAuth() {
  if (!$("#payView").hidden) return;   // the paywall owns the screen until paid
  if (!$("#updateView").hidden) return; // …and the update gate owns it longer
  $("#authView").hidden = false;
  $("#mainView").hidden = true;
}

const SPLASH_MIN_MS = 1500;

/* ------------------------------------------------------------- paywall
   v1.5.0 - the ₦2,500 one-time unlock. Shown on FIRST load, before the
   router-password login: slide-by-slide feature intro on the left, pay
   button on the right (Paystack Inline), plus the reinstall path where a
   saved licence code is re-entered. */
let payInfo = null;          // last /api/applicense payload
let payDeckTmr = null;
let payPendingRef = null;    // reference of the checkout we opened
let payDone = false;         // a verify already succeeded for it

/* force-update gate (v1.5.0): remote min_version beats everything -
   updating is what brings the new paywall to older installs. */
function showUpdate(u) {
  fadeSplash();
  $("#noOduView").hidden = true;
  $("#payView").hidden = true;
  $("#authView").hidden = true;
  $("#mainView").hidden = true;
  $("#updMsg").textContent = (u && u.message) ||
    "A newer version of ODU Tracker is required.";
  $("#updGo").href = (u && u.url) ||
    "https://odu-tracker-site.vercel.app/#download";
  $("#updStatus").textContent = (u && u.latest)
    ? `you have ${u.current} · latest is ${u.latest}`
    : "";
  $("#updateView").hidden = false;
}

$("#updRetry").onclick = async () => {
  const btn = $("#updRetry"), st = $("#updStatus");
  btn.disabled = true; st.textContent = "checking…";
  try {
    const d = await api("/api/updatecheck", {method: "POST"});
    if (d && d.update && d.update.required) {
      showUpdate(d.update);              // still behind - refresh message
      st.textContent = `you have ${d.update.current} · latest is ${d.update.latest}`;
    } else {
      location.reload();                 // gate lifted: fresh boot
    }
  } catch (e) {
    st.textContent = "cannot check right now - try again shortly";
  } finally { btn.disabled = false; }
};

function showPaywall(trial) {
  if (!$("#updateView").hidden) return;  // update gate outranks the paywall
  fadeSplash();
  $("#noOduView").hidden = true;
  $("#authView").hidden = true;
  $("#mainView").hidden = true;
  // 24h trial context: explain an expired window, and offer a way back
  // into the app while it is still running (the header chip opens this).
  const onTrial = !!(trial && trial.active);
  const ended = !!(trial && trial.ended);
  const note = $("#payTrialNote");
  note.hidden = !(onTrial || ended);
  note.textContent = ended
    ? "Your 24-hour free trial has ended. Unlock for ₦2,500 to keep using ODU Tracker."
    : "You're on the free trial - everything is unlocked until it runs out.";
  $("#payTrialBack").hidden = !onTrial;
  $("#payView").hidden = false;
  startPayDeck();
  loadPayInfo();
}

$("#payTrialBack").onclick = () => { $("#payView").hidden = true; boot(); };

/* ---------------------------------------------------- trial chip (v1.5.0)
   Countdown in the header while the free trial runs; tapping it opens the
   paywall (with the way back). The SERVER is the authority - this is only
   the mirror of /api/meta's trial block, aged by the local clock. */
let trialState = null, trialPaid = false, trialTick = null;

function updateTrialChip(trial, paid) {
  trialState = (trial && typeof trial === "object") ? trial : null;
  trialPaid = !!paid;
  paintTrialChip();
  if (!trialTick) trialTick = setInterval(paintTrialChip, 30000);
}

function paintTrialChip() {
  const chip = $("#trialChip");
  if (!chip) return;
  const st = trialState;
  if (trialPaid || !st || !st.active || !st.expires_at) {
    chip.hidden = true;
    return;
  }
  const left = st.expires_at - Math.floor(Date.now() / 1000);
  if (left <= 0) {
    // window ran out: flip to the paywall now - the server gate would
    // 403 the very next data poll anyway
    showPaywall(Object.assign({}, st, {active: false, ended: true}));
    return;
  }
  const h = Math.floor(left / 3600), m = Math.floor((left % 3600) / 60);
  $("#trialChipTxt").textContent = h > 0 ? `Trial ${h}h ${m}m` : `Trial ${m}m`;
  chip.hidden = false;
}

$("#trialChip").onclick = () => showPaywall(trialState);

async function loadPayInfo() {
  try {
    const d = await api("/api/applicense");
    payInfo = d;
    $("#payDevCode").textContent = d.device_code || "…";
    if (d.paid) renderPayDone(d);          // already unlocked: skip the ask
  } catch (e) {
    $("#payErr").textContent = "licensing service unreachable - retry shortly";
  }
}

function startPayDeck() {
  const slides = [...document.querySelectorAll("#payDeck .p-slide")];
  const dots = [...document.querySelectorAll("#payDots button")];
  if (!slides.length) return;
  let i = 0;
  const show = (n) => {
    i = (n + slides.length) % slides.length;
    slides.forEach((s, k) => s.classList.toggle("on", k === i));
    dots.forEach((d, k) => d.classList.toggle("on", k === i));
  };
  document.getElementById("payDots").onclick = (e) => {
    const b = e.target.closest("[data-go]");
    if (b) { show(+b.dataset.go); restart(); }
  };
  if (payDeckTmr) clearInterval(payDeckTmr);
  const restart = () => {
    if (payDeckTmr) clearInterval(payDeckTmr);
    payDeckTmr = setInterval(() => show(i + 1), 5500);
  };
  restart();
}

function renderPayDone(d) {
  if (payDeckTmr) { clearInterval(payDeckTmr); payDeckTmr = null; }
  $("#payStep").hidden = true;
  $("#payDone").hidden = false;
  $("#doneDevCode").textContent = (d && (d.unlock_code || d.device_code)) || "…";
}

function loadPaystack(cb) {
  if (window.PaystackPop) return cb();
  const s = document.createElement("script");
  s.src = "https://js.paystack.co/v1/inline.js";
  s.onload = cb;
  s.onerror = () => { $("#payErr").textContent =
    "cannot load Paystack - check your internet connection"; };
  document.head.appendChild(s);
}

async function verifyPay(ref, quiet) {
  if (!ref) {
    $("#payErr").textContent = "missing payment reference - tap “I'VE PAID” to retry";
    return;
  }
  const err = $("#payErr");
  const btn = $("#payBtn");
  err.textContent = "confirming your payment with Paystack…";
  btn.disabled = true;
  try {
    const d = await api("/api/applicense/verify", {method: "POST",
      body: JSON.stringify({reference: ref})});
    payDone = true;
    toast("payment confirmed - welcome aboard");
    renderPayDone(d);
  } catch (e) {
    const msg = (e && e.message) || "verification failed - try again";
    // a bank transfer may still be settling when the popup closed: the
    // quiet path (auto-retry from onClose) gets a gentle hint instead of
    // a scary error - the charge might just need a few more seconds
    let text = msg;
    if (quiet && /ongoing|not confirmed|failed|not found/i.test(msg)) {
      text = "not confirmed yet - if your transfer went through, wait a few seconds and tap “I'VE PAID”";
    } else if (/cannot reach|unreachable|timed? ?out|network|connection/i.test(msg)) {
      // verifying only RE-READS the transaction, it never charges again, so
      // a failed verify costs the buyer nothing. Saying that matters: a
      // buyer whose app cannot phone home assumes the money vanished.
      // The technical reason is written to the app's event log instead.
      text = "couldn't confirm the payment just now - your money is safe, tap I'VE PAID to try again";
    }
    err.textContent = text;
  } finally {
    btn.disabled = false;
  }
}

$("#payBtn").onclick = () => {
  const err = $("#payErr");
  err.textContent = "";
  const pk = payInfo && payInfo.paystack && payInfo.paystack.public_key;
  if (!pk || pk.indexOf("REPLACE") !== -1) {
    err.textContent = "payments are not configured on this build yet";
    return;
  }
  const email = $("#payEmail").value.trim() || "customer@odutracker.app";
  loadPaystack(() => {
    // one reference generated HERE, before the popup opens: whatever the
    // popup reports (or fails to report) we can always verify this one
    const ref = "OT" + Date.now() + Math.floor(Math.random() * 9000 + 1000);
    payPendingRef = ref;
    try { localStorage.setItem("odu.pay_ref", ref); } catch {}
    payDone = false;
    $("#payVerify").hidden = false;
    const onPaid = (res) => {
      const paidRef = (res && (res.reference || res.trxref)) || ref;
      payPendingRef = paidRef;
      try { localStorage.setItem("odu.pay_ref", paidRef); } catch {}
      verifyPay(paidRef);
    };
    const handler = window.PaystackPop.setup({
      key: pk,
      email: email,
      amount: (payInfo && payInfo.price_kobo) || 250000,
      currency: "NGN",
      ref: ref,
      label: "ODU Tracker - lifetime unlock",
      callback: onPaid,     // Paystack Inline v1 success callback
      onSuccess: onPaid,    // Paystack Inline v2 compatibility
      onClose: () => {
        if (!payDone && payPendingRef) verifyPay(payPendingRef, true);
      },
    });
    handler.openIframe();
  });
};

// manual escape hatch: "I've paid, why no code?" - re-verify the last ref
$("#payVerify").onclick = () => {
  const ref = payPendingRef || (localStorage.getItem("odu.pay_ref") || "");
  if (ref) { payPendingRef = ref; verifyPay(ref); }
  else $("#payErr").textContent = "no payment found yet - tap PAY first";
};

$("#payActivate").onclick = async () => {
  const err = $("#actErr");
  err.textContent = "";
  const btn = $("#payActivate");
  const code = $("#payCode").value.trim();
  if (!code) { err.textContent = "paste your licence code first"; return; }
  btn.disabled = true; btn.textContent = "ACTIVATING…";
  try {
    const d = await api("/api/applicense/activate", {method: "POST",
      body: JSON.stringify({code: code})});
    toast("licence restored");
    renderPayDone(d);
  } catch (e) {
    err.textContent = (e && e.message) || "that code did not work";
  } finally {
    btn.disabled = false; btn.textContent = "ACTIVATE";
  }
};

function copyText(text, btn, label) {
  const done = () => { const old = btn.textContent; btn.textContent = "COPIED";
    setTimeout(() => { btn.textContent = old || label; }, 1400); };
  if (navigator.clipboard) { navigator.clipboard.writeText(text).then(done); return; }
  const ta = document.createElement("textarea");
  ta.value = text; document.body.appendChild(ta); ta.select();
  document.execCommand("copy"); ta.remove(); done();
}
$("#payCopy").onclick = () => copyText($("#payDevCode").textContent, $("#payCopy"));
$("#doneCopy").onclick = () => copyText($("#doneDevCode").textContent, $("#doneCopy"), "COPY");
$("#doneGo").onclick = () => { $("#payView").hidden = true; boot(); };

async function boot() {
  initTheme();
  initOfflineState();
  registerPwa();
  initPwaInstall();
  const t0 = Date.now();
  try {
    const meta = await api("/api/meta");
    const wait = Math.max(0, SPLASH_MIN_MS - (Date.now() - t0));
    setTimeout(() => route(meta), wait);
  } catch (e) {
    $("#splashStatus").textContent = "tracker service unreachable…";
    setTimeout(boot, 2500);
  }
}

function fadeSplash() {
  const s = $("#splashView");
  s.classList.add("fade");
  setTimeout(() => { s.hidden = true; }, 420);
}

function showNoOdu() {
  fadeSplash();
  $("#noOduView").hidden = false;
  startOduWatch();
}

let oduWatchTmr = null;
function startOduWatch() {
  if (oduWatchTmr) clearInterval(oduWatchTmr);
  oduWatchTmr = setInterval(async () => {
    try {
      const c = await api("/api/check");
      if (c.odu) { clearInterval(oduWatchTmr); oduWatchTmr = null; $("#noOduView").hidden = true; boot(); }
    } catch { /* keep watching */ }
  }, 4000);
}
$("#noOduRetry").onclick = async () => {
  $("#noOduStatus").textContent = "checking…";
  try {
    const c = await api("/api/check");
    if (c.odu) {
      $("#noOduView").hidden = true;
      if (oduWatchTmr) { clearInterval(oduWatchTmr); oduWatchTmr = null; }
      boot();
    } else {
      $("#noOduStatus").textContent =
        `still nothing at ${c.ip || "192.168.0.1"} - the app also scans the usual gateway addresses (192.168.1.1 for FibreX and Airtel, 192.168.254.1 for Airtel, etc.). Are you on the router's Wi-Fi / Ethernet?`;
      setTimeout(() => $("#noOduStatus").textContent =
        "Waiting for the ODU network… rechecking every 4 s", 3000);
    }
  } catch (e) {
    $("#noOduStatus").textContent = "tracker backend unreachable";
  }
};

async function route(meta) {
  if (meta.update && meta.update.required) { showUpdate(meta.update); return; }
  $("#updateView").hidden = true;
  // router capability flags (from /api/meta): ZLT/ODU = full product,
  // ZTE/FibreX class = monitor only (no vouchers / captive portal / MAC
  // gate). Missing flags default to full so an older engine still works.
  S.feat = Object.assign({zlt: true, vouchers: true, portal: true},
                         meta.features || {});
  S.routerKind = meta.router_kind || (S.feat.zlt ? "zlt" : "");
  const trial = meta.trial || null;
  // pay first, always - unless the 24h trial still has time on it
  if (!meta.paid && !(trial && trial.active)) { showPaywall(trial); return; }
  $("#payView").hidden = true;
  updateTrialChip(trial, meta.paid);
  if (!meta.reachable || !meta.odu) { showNoOdu(); return; }
  fadeSplash();
  if (meta.authed) { enterMain(); return; }
  showAuth();
  $("#authTitle").textContent = meta.setup_done ? "Welcome back" : "Set up your tracker";
  $("#authSub").textContent = meta.setup_done
    ? "Sign in with your ODU admin password, one time, then this PC is remembered for 30 days."
    : "Create the link to your router: enter the ODU admin password (it is stored only on this PC).";
  const lockWarn = meta.lock_secs && meta.lock_secs > 3600
    ? `⚠ Router login locked ${(meta.lock_secs / 3600).toFixed(1)} h remaining`
    : (meta.lock_secs ? `Router login cooldown, try again in ${meta.lock_secs}s` : "");
  const lowWarn = meta.attempts_left != null && meta.attempts_left <= 2
    ? `⚠ Only ${meta.attempts_left} login attempt${meta.attempts_left === 1 ? "" : "s"} left before a 24h router lock, only type the correct password`
    : "";
  const warn = lockWarn || lowWarn;
  if (warn) {
    const c = $("#authAttempts");
    c.hidden = false; c.classList.add("warn");
    c.textContent = warn;
  }
  $("#brandIp").textContent = `Router ${meta.router_ip} · local only · nothing leaves your LAN`;
}

$("#authForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const btn = $("#authBtn");
  btn.disabled = true; btn.textContent = "Signing in…";
  $("#authErr").textContent = "";
  try {
    const res = await api("/api/login", {method: "POST", body: JSON.stringify({
      password: $("#authPass").value,
      remember: $("#authRemember").checked,
    })});
    // the router reports which enforcement commands it answered while it was
    // being signed in - take them now, so tabs and buttons that firmware has
    // no command for are hidden before they can be tapped
    if (res && res.features) {
      S.feat = Object.assign({zlt: true, vouchers: true, portal: true},
                             res.features);
      S.routerKind = res.router_kind || S.routerKind;
    }
    enterMain();
  } catch (e) {
    $("#authErr").textContent = e.message.replace("password required", "Enter a password");
  } finally {
    btn.disabled = false; btn.textContent = "Sign in →";
  }
});
$("#eyeBtn").onclick = () => {
  const p = $("#authPass");
  p.type = p.type === "password" ? "text" : "password";
};

function enterMain() {
  $("#authView").hidden = true;
  $("#mainView").hidden = false;
  bindNav();
  applyFeatureGates();
  refreshAll();
  startTimers();
  // deep link: /?tab=vouchers opens straight on that tab (support links,
  // scripted captures)
  const want = new URLSearchParams(location.search).get("tab");
  if (want && $(`main [data-view="${want}"]`)) go(want);
}

/* Router capability gates: a FibreX/ZTE gateway is monitor-only - the
   Vouchers tab (codes, SIM data cap, MAC gate, captive portal) has nothing
   to enforce there, so the tab is hidden instead of erroring on every poll.
   Airtel's ODU speaks the same protocol but exposes no MAC gate, so it lands
   in the same state through OduRouter's capability probe. Set from the flag
   rather than only hiding, so re-running it after a fresh login corrects a
   guess made before the router had answered. */
function applyFeatureGates() {
  $$("[data-tabs] .navlink").forEach(el => {
    if (el.dataset.tab === "vouchers") el.hidden = !S.feat.vouchers;
  });
}

/* ---------------------------------------------------------------- nav */
let navBound = false;
function bindNav() {
  if (navBound) return;
  navBound = true;
  $$("[data-tabs] .navlink").forEach(el => el.onclick = () => go(el.dataset.tab));
  document.addEventListener("click", e => {          // inline links jump to tabs
    const l = e.target.closest("a.link[data-tab]");
    if (l) go(l.dataset.tab);
  });
}
function go(tab) {
  if (tab === "vouchers" && !S.feat.vouchers) tab = "dashboard";
  $$("[data-tabs] .navlink").forEach(el => el.classList.toggle("active", el.dataset.tab === tab));
  $$("main [data-view]").forEach(el => el.hidden = el.dataset.view !== tab);
  const titles = {
    dashboard: ["Dashboard", "Live view of your ODU"],
    devices:   ["Devices", "Every device this ODU has seen"],
    websites:  ["Websites", "Per-device browsing activity (DNS log)"],
    vouchers:  ["Vouchers", "Codes, shared data pool & device gating"],
    speed:     ["Speed test", "Real throughput over your line"],
    signal:    ["Signal & outages", "5G/4G antenna placement meter & ISP uptime log"],
    alerts:    ["Alerts", "New devices, soft cuts and router events"],
    settings:  ["Settings", "Budget alerts, counter resets, DNS log, raw data"],
  };
  const t = titles[tab] || ["ODU Tracker", ""];
  $("#pageTitle").textContent = t[0];
  $("#pageSub").textContent = t[1];
  loadTab(tab);
}
function loadTab(tab) {
  if (tab === "devices") pollDevices();
  if (tab === "websites") { pollSites(); pollDnscfg(); }
  if (tab === "vouchers") pollVouchers();
  if (tab === "speed") { pollSpeed(); pollAlertBadge(); }
  if (tab === "signal") pollSignal();
  if (tab === "alerts") pollAlerts();
  if (tab === "settings") { pollDnscfg(); renderResetNote(); loadBudgetForm(); checkSettingsUpdate(false); }
}

/* ---------------------------------------------------------------- timers */
function startTimers() {
  const every = (ms, fn, key) => {
    if (S.tmrs[key]) clearInterval(S.tmrs[key]);
    S.tmrs[key] = setInterval(() => { if (!document.hidden) fn(); }, ms);
  };
  every(10000, pollStatus, "status");
  every(20000, pollUsage, "usage");
  every(30000, pollDevices, "devices");
  every(30000, pollSites, "sites");
  every(30000, () => { if (visibleTabIs("vouchers")) pollVouchers(); }, "vouchers");
  every(20000, pollAlertBadge, "alerts");
  every(5000, () => { if (visibleTabIs("dashboard")) pollRates(); }, "rates");
  every(5000, () => { if (speedRunning()) pollSpeed(true); }, "speed");
}
const visibleTabIs = t => !$$(`main [data-view="${t}"]`)[0].hidden;

/* ---------------------------------------------------------------- status */
async function pollStatus() {
  try {
    const d = await api("/api/status");
    S.lastStatus = d;
    const st = d.flow || {};
    const u = d.usage || {};
    if (d.budget) renderBudgetCard(d.budget);
    // KPIs
    $("#kpiMonth").textContent = d.rates ? fmtGB(st.total_mb) : "…";
    const limitGB = st.limit_switch === "1" || st.limit_switch === 1
      ? parseFloat(st.limit_size) : null;
    const usedGB = st.total_mb != null ? st.total_mb / 1024 : null;
    if (limitGB > 0 && usedGB != null) {
      const pct = Math.min(100, usedGB / limitGB * 100);
      $("#kpiMonthMeter > div").style.width = pct.toFixed(1) + "%";
      $("#kpiMonthSub").textContent = `${pct.toFixed(0)}% of ${parseFloat(limitGB).toFixed(0)} GB plan · down ${fmtGB(st.down_mb)} / up ${fmtGB(st.up_mb)}`;
    } else {
      $("#kpiMonthMeter > div").style.width = "0%";
      $("#kpiMonthSub").textContent = `down ${fmtGB(st.down_mb)} · up ${fmtGB(st.up_mb)} (meter off)`;
    }
    $("#kpiReset").textContent = d.since_reset ? fmtG(d.since_reset.gb) : "…";
    $("#kpiResetSub").textContent = d.since_reset ? "since " + fmtDT(d.since_reset.ts) : "no reset yet";
    $("#kpiToday").textContent = d.day_usage != null ? fmtG(d.day_usage) : "…";
    $("#kpiRateNow").textContent = fmtMbp(d.rates?.current) + " Mbps";
    $("#kpiRateSub").textContent = `1-h avg ${fmtMbp(d.rates?.avg_hour)} · 10-m ${fmtMbp(d.rates?.avg_10m)}`;
    // chips
    const lvl = d.sys?.signal_lvl, op = d.sys?.network_operator;
    $("#chipSignal").textContent = lvl != null ? `▮ ${lvl}/5` : "…";
    $("#chipNet").textContent = `${d.sys?.network_type_str || "…"} · ${op || ""}`;
    const ok = d.poll?.logged_in && !d.poll?.error;
    $("#chipStatus").innerHTML = ok
      ? '<span class="chip-ic ok">✓</span><span>Live</span>'
      : `<span class="chip-ic warn">•</span><span>Link down</span>`;
    $("#chipMonth").textContent = fmtGB(st.total_mb);
    // system kv
    const net = d.network || {};
    const rows = [
      ["Board", `${d.sys?.board_type || "…"}`],
      ["IDU", d.sys?.idu_dev_type || "…"],
      ["Firmware", d.wan?.fw || "…"],
      ["WAN IP", d.wan?.wan_ip || "…"],
      ["Uptime", (d.wan?.uptime != null && d.wan.uptime !== "") ? Math.round(d.wan.uptime / 3600) + " h" : "…"],
      ["SSID", `${d.wan?.ssid24 || ""}${d.wan?.ssid58 ? " · " + d.wan.ssid58 : ""}`],
      ["RSRP", d.signal?.rsrp != null ? d.signal.rsrp + " dBm" : (d.signal?.rsrp_5g != null ? d.signal.rsrp_5g + " dBm (5G)" : "…")],
      ["Battery", d.battery && d.battery.battery_capacity ? d.battery.battery_capacity + "%" : "…"],
    ].concat(net.temp != null ? [["Temp", net.temp + " °C"]] : []);
    $("#sysKv").innerHTML = rows.map(r => `<span>${esc(r[0])}</span><b>${esc(r[1])}</b>`).join("");
    // conn dot
    $("#connDot").className = "dot " + (ok ? "on" : "off");
    $("#connText").textContent = ok ? "router connected" : "router offline";
  } catch { /* transient */ }
}

/* ---------------------------------------------------------------- usage & rates */
async function pollUsage() {
  try {
    // three modes: a rolling hour window, everything since install, or the
    // calendar month (which carries the router's own counter)
    const mode = String(S.usageHours);
    const d = await api(mode === "month" ? "/api/usage?month=1"
                      : mode === "install" ? "/api/usage?since=install"
                      : `/api/usage?hours=${mode}`);
    const rows = d.series || [];
    const total = rows.reduce((a, r) => a + (r.delta || 0), 0);
    const cfgType = {bar: "bar", line: "line", area: "area", donut: "donut"}[S.usageType];
    if (cfgType === "donut") {
      const st = S.lastStatus?.flow || {};
      const dl = +st.down_mb || 0, ul = +st.up_mb || 0;
      chart($("#usageChart"), {type: "donut", height: 210,
        parts: [
          {label: "Download (month)", value: dl},
          {label: "Upload (month)", value: ul},
        ].filter(p => p.value > 0),
        fmt: v => fmtGB(v), center: mode === "month" ? "month total" : "month"});
    } else if (mode === "month" || mode === "install") {
      const labeled = rows.map(r => ({ts: r.ts, v: r.delta,
        label: new Date(r.ts * 1000).toLocaleDateString([], {day: "numeric", month: "short"})}));
      const since = d.first ? ` · recording since ${fmtDT(d.first)}` : "";
      $("#usageNote").textContent = mode === "month"
        ? `${fmtG(total)} this month${since}` + (rows.length ? "" : ", no samples recorded yet")
        : `${fmtG(total)} since install${since || ", no samples recorded yet"}`;
      chart($("#usageChart"), {type: cfgType, series: labeled, unit: "GB",
        height: 210, color: "#3fd68e", fmt: v => v.toFixed(v >= 10 ? 1 : 2) + " GB"});
    } else {
      const h = +mode;
      const span = h >= 168 ? `${Math.round(h / 24)} days` : `${h} h`;
      $("#usageNote").textContent =
        `${fmtG(total)} used in the last ${span} · sampled every 15 s`;
      chart($("#usageChart"), {type: cfgType, series: bucketize(rows, h),
        unit: "GB", height: 210, fmt: v => v.toFixed(v >= 10 ? 1 : 2) + " GB"});
    }
  } catch { /* transient */ }
}
/* aggregate usage deltas into labelled buckets based on window size */
function bucketize(rows, hours) {
  if (!rows.length) return [];
  const per = hours <= 6 ? 900 : hours <= 24 ? 3600 : hours <= 72 ? 10800
            : hours <= 168 ? 21600 : 86400;
  const map = new Map();
  for (const r of rows) {
    const k = Math.floor(r.ts / per) * per;
    map.set(k, (map.get(k) || 0) + (r.delta || 0));
  }
  const out = [];
  for (const [ts, v] of map) {
    const d = new Date(ts * 1000);
    out.push({ts, v,
      label: hours >= 72
        ? d.toLocaleDateString([], {day: "2-digit", month: "short"})
        : d.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"})});
  }
  return out.sort((a, b) => a.ts - b.ts);
}

async function pollRates() {
  try {
    const d = await api(`/api/rates?minutes=${S.ratesMinutes}`);
    const rows = (d.series || []).map(r => ({ts: r.ts, v: r.mbps || 0, label: fmtT(r.ts)}));
    $("#ratesNote").textContent = rows.length
      ? `peak ${fmtMbp(Math.max(...rows.map(r => r.v)))} Mbps · avg ${fmtMbp(rows.reduce((a, r) => a + r.v, 0) / rows.length)} Mbps`
      : "waiting for throughput samples…";
    chart($("#ratesChart"), {type: S.ratesType, series: rows.slice(), unit: "Mbps",
      height: 200, color: "#6fa7ff", fmt: v => v.toFixed(2)});
  } catch { /* transient */ }
}

/* ---------------------------------------------------------------- devices */
async function pollDevices() {
  try {
    const d = await api("/api/devices");
    S.devices = d.devices || [];
    const hiddenN = d.hidden_count || 0;
    const restoreBtn = $("#btnDevRestore");
    if (restoreBtn) {
      restoreBtn.hidden = hiddenN <= 0;
      restoreBtn.textContent = `Restore ${hiddenN} removed`;
    }
    $("#devOnlineCount").textContent = `${S.devices.filter(x => x.online).length} online / ${S.devices.length} known`;
    // dashboard chips
    const online = S.devices.filter(x => x.online);
    $("#devChips").innerHTML = online.map(x => {
      const ic = CAT_ICON[x.category] ? CAT_ICON[x.category] + " " : "";
      return `<span class="chip"><b style="max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${ic}${esc(devDisplayName(x))}</b>${esc(x.last_ip || "")}</span>`;
    }).join("")
      || '<span class="empty" style="padding:6px">none right now</span>';
    renderDevTable();
    // leaderboard driven by the sites/rank cache (refreshed by its own timer)
    renderRank();
  } catch { /* transient */ }
}
const CAT_ICON = { phone: "📱", laptop: "💻", tv: "📺", tablet: "📲", console: "🎮", iot: "🔌" };
function devDisplayName(x) { return (x && (x.nickname || x.display_name || x.last_hostname)) || "unknown"; }
function fmtLeft(untilTs) {
  const s = Math.max(0, Math.round(untilTs - Date.now() / 1000));
  if (s < 60) return s + "s left";
  if (s < 3600) return Math.ceil(s / 60) + "m left";
  return (s / 3600).toFixed(1) + "h left";
}

function renderDevTable() {
  const q = ($("#devSearch").value || "").toLowerCase();
  const rows = S.devices.filter(x =>
    !q || `${x.nickname || ""} ${x.last_hostname} ${x.last_ip} ${x.mac} ${x.vendor}`.toLowerCase().includes(q));
  $("#devTable tbody").innerHTML = rows.map(x => {
    const lvl = (x.risklevel || "unknown").toLowerCase();
    const badge = x.online ? '<span class="badge green">online</span>'
      : '<span class="badge gray">offline</span>';
    const flags = [];
    if (x.trusted) flags.push('<span class="badge green">trusted</span>');
    if (x.softcut) {
      const rem = x.softcut_until ? ` · ${fmtLeft(x.softcut_until)}` : "";
      flags.push(`<span class="badge orange">soft cut${rem}</span>`);
    }
    if (x.schedule && x.schedule.enabled) {
      flags.push(`<span class="badge ${x.schedule_active ? "orange" : "gray"}">sched ${esc(x.schedule.start)}–${esc(x.schedule.end)}</span>`);
    }
    if (!x.trusted && x.age_days < 7) flags.push('<span class="badge yellow">new</span>');
    const ic = CAT_ICON[x.category] ? `<span class="dev-ic">${CAT_ICON[x.category]}</span>` : "";
    const dname = devDisplayName(x);
    const subParts = [];
    if (x.nickname && x.last_hostname && x.nickname !== x.last_hostname) subParts.push(x.last_hostname);
    subParts.push(x.vendor || (x.mac.startsWith("2E") || x.mac.startsWith("62") ? "randomized MAC" : "unknown vendor"));
    return `<tr>
      <td>${ic}<b>${esc(dname)}</b><br><span class="tagline">${esc(subParts.join(" · "))}</span></td>
      <td class="mono">${esc(x.last_ip || "…")}</td>
      <td class="mono" style="font-size:.72rem">${esc(x.mac)}</td>
      <td>${badge}<div style="margin-top:5px;display:flex;gap:5px;flex-wrap:wrap">${flags.join("")}</div></td>
      <td><span class="tr-pill tr-${lvl}" title="score ${(+x.riskscore).toFixed(2)}">${lvl}</span></td>
      <td>${fmtDT(x.first_seen)}</td>
      <td class="right"><div class="act-row">
        <button class="btn xs" data-act="manage" data-mac="${esc(x.mac)}" title="Rename, pause timer, or schedule">Edit</button>
        <button class="btn xs" data-act="trust" data-mac="${esc(x.mac)}">${x.trusted ? "Untrust" : "Trust"}</button>
        <button class="btn xs ${x.softcut ? "" : "warn"}" data-act="softcut" data-mac="${esc(x.mac)}" title="DNS hijack (keeps WiFi)">${x.softcut ? "Lift Cut" : "Soft Cut"}</button>
        <button class="btn xs danger" data-act="remove" data-mac="${esc(x.mac)}" title="Remove device from list">Remove</button>
      </div></td></tr>`;
  }).join("") || '<tr><td colspan="7"><div class="empty">no devices matched</div></td></tr>';
}
$("#devSearch").addEventListener("input", renderDevTable);
const _btnDevRestore = $("#btnDevRestore");
if (_btnDevRestore) {
  _btnDevRestore.addEventListener("click", async () => {
    try {
      await api("/api/devices/restore", {method: "POST"});
      toast("Removed devices restored");
      pollDevices();
    } catch (err) { toast("Failed: " + err.message); }
  });
}
const _btnDevClearAll = $("#btnDevClearAll");
if (_btnDevClearAll) {
  _btnDevClearAll.addEventListener("click", () =>
    armConfirm(_btnDevClearAll, "Tap again to remove ALL devices", "Remove all", async () => {
      try {
        await api("/api/devices/clear", {method: "POST"});
        toast("All devices removed");
        pollDevices();
      } catch (err) { toast("Failed: " + err.message); }
    }));
}
document.addEventListener("click", async e => {
  const b = e.target.closest('button[data-act="manage"],button[data-act="trust"],button[data-act="softcut"],button[data-act="remove"]');
  if (!b) return;
  const {act, mac} = b.dataset;
  if (act === "manage") {
    openDevModal(mac);
    return;
  }
  try {
    if (act === "trust") {
      const dev = S.devices.find(x => x.mac === mac);
      await api(`/api/devices/${mac}/trust`, {method: "POST",
        body: JSON.stringify({trusted: !(dev && dev.trusted)})});
      toast("Trust updated");
    } else if (act === "softcut") {
      const dev = S.devices.find(x => x.mac === mac);
      await api(`/api/devices/${mac}/softcut`, {method: "POST",
        body: JSON.stringify({softcut: !(dev && dev.softcut)})});
      toast(dev && dev.softcut ? "Soft cut removed" : "Device soft cut (DNS hijack)");
    } else if (act === "remove") {
      const dev = S.devices.find(x => x.mac === mac);
      await api(`/api/devices/${mac}`, {method: "DELETE",
        body: JSON.stringify({extra_macs: (dev && dev.duplicate_macs) || []})});
      toast("Device removed from list");
    }
    pollDevices();
  } catch (err) { toast("Failed: " + err.message); }
});

/* ------------------------------------------------ paid-feature licence */
let licState = null;
function applyLicense(d) {
  licState = d;
  const locked = !!(d && d.locked);
  const lk = $("#vLocked"), body = $("#vBody");
  if (lk) lk.hidden = !locked;
  if (body) body.hidden = locked;
  if (locked) $("#licDevCode").value = (d && d.device_code) || "";
  const pz = $("#licPaused");
  if (pz) { pz.hidden = !(d && d.paused);
    if (d && d.paused) pz.textContent = "⏸ " + d.paused; }
}
async function pollLicense() {
  try { applyLicense(await api("/api/license")); } catch { /* transient */ }
}
function saveText2(text, ok) {
  if (navigator.clipboard) { navigator.clipboard.writeText(text); toast(ok); return; }
  const ta = document.createElement("textarea");
  ta.value = text; document.body.appendChild(ta); ta.select();
  document.execCommand("copy"); ta.remove(); toast(ok);
}
$("#btnLicCopy").addEventListener("click", () =>
  saveText2($("#licDevCode").value.trim(), "Device code copied - send it after payment"));
$("#btnLicUnlock").addEventListener("click", async () => {
  const btn = $("#btnLicUnlock");
  btn.disabled = true;
  try {
    const r = await fetch("/api/license/unlock", { method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: $("#licCode").value.trim() }) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { $("#licErr").textContent = d.error || "invalid code"; return; }
    $("#licErr").textContent = "";
    $("#licCode").value = "";
    applyLicense(d);
    toast("Vouchers unlocked 🎉");
    pollVouchers();
  } catch (err) { $("#licErr").textContent = "network error"; }
  btn.disabled = false;
});

/* ---------------------------------------------------------------- vouchers */
function fillClaimDevices() {
  const sel = $("#vClaimDev");
  if (!sel) return;
  const keep = sel.value;
  const devs = S.devices || [];
  sel.innerHTML = '<option value="">auto (this device)</option>' +
    devs.map(x => `<option value="${esc(x.mac)}">${esc(x.last_hostname || x.mac)} · ${esc(x.last_ip || "")}</option>`).join("");
  if (keep) sel.value = keep;
}

async function pollVouchers() {
  try {
    const lic = await api("/api/license");
    applyLicense(lic);
    if (lic.locked) return;
    if (!S.devices) {
      try { const dd = await api("/api/devices"); S.devices = dd.devices || []; } catch { /* transient */ }
    }
    fillClaimDevices();
    const d = await api("/api/vouchers?gate=1");
    S.vouchers = d.vouchers || [];
    S.portalUrl = d.portal_url || "";
    renderVoucherPool(d.pool || {});
    renderVoucherRevenue(d.revenue || {});
    renderVoucherGate(d.gate);
    renderVoucherWps(d.wps);
    renderVoucherTable(S.vouchers);
    try { renderVoucherUsage(await api("/api/voucher/usage")); } catch { /* transient */ }
    try { renderPortal(await api("/api/dnscfg")); } catch { /* transient */ }
  } catch { /* transient */ }
}

function renderVoucherUsage(u) {
  const tb = $("#vUsageTable tbody");
  if (!tb) return;
  const rows = (u && u.devices) || [];
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="6"><div class="empty">no claimed devices yet</div></td></tr>';
    return;
  }
  const fmtGB = mb => (mb / 1024).toFixed(mb >= 10240 ? 0 : 1) + " GB";
  tb.innerHTML = rows.map(r => {
    const pct = r.quota_mb ? Math.min(100, Math.round(100 * r.used_mb / r.quota_mb)) : 0;
    const badge = r.exhausted
      ? '<span class="badge red">cut off</span>'
      : (pct >= 80 ? `<span class="badge yellow">${pct}%</span>`
                   : `<span class="badge green">${pct}%</span>`);
    const dev = (S.devices || []).find(x => x.mac.toUpperCase() === r.mac.toUpperCase());
    const name = dev ? devDisplayName(dev) : r.mac;
    return `<tr><td class="mono">${esc(name)}</td>` +
      `<td class="right">${fmtGB(r.used_mb)}</td>` +
      `<td class="right">${fmtGB(r.quota_mb)}</td>` +
      `<td class="right">${fmtGB(r.remaining_mb)}</td>` +
      `<td>${badge}</td>` +
      `<td class="right"><div class="act-row"><button class="btn xs danger" data-vdevdel="${esc(r.mac)}">Remove</button></div></td></tr>`;
  }).join("");
}

function renderPortal(p) {
  const el = $("#vPortal");
  if (!p) { el.innerHTML = '<span class="tagline">not loaded</span>'; return; }
  const parts = [];
  parts.push(p.enforced
    ? '<span class="badge green">ARMED</span>'
    : '<span class="badge yellow">disarmed</span>');
  const dns = p.bindError
    ? `<b>DNS :${p.port}</b> <span class="badge red">${esc(p.bindError)}</span>`
    : (p.enabled
        ? `<b>DNS :${p.port}</b> <span class="badge green">up</span>`
        : `<b>DNS :${p.port}</b> <span class="tagline">off</span>`);
  parts.push(dns);
  const pt = p.portal || {};
  parts.push(pt.error
    ? `<b>portal :${pt.port}</b> <span class="badge red">${esc(pt.error)}</span>`
    : (pt.running
        ? `<b>portal :${pt.port}</b> <span class="badge green">up</span>`
        : '<span class="tagline">portal down</span>'));
  if (p.myIp) parts.push(`<span class="tagline">this PC ${esc(p.myIp)}</span>`);
  if (p.enforced && p.myIp)
    parts.push(`<span class="tagline">claim page <b>http://${esc(p.myIp)}/</b></span>`);
  if (p.hijacked) parts.push(`<span class="tagline">${p.hijacked} hijacked</span>`);
  if (!p.dns_pointed_at_app)
    parts.push('<span class="badge yellow">router DNS not pointing here</span>');
  if (p.enforced && p.myIp && p.router_dns_vice && p.router_dns_vice !== p.myIp)
    parts.push('<span class="badge yellow">secondary DNS bypasses the cut</span>');
  el.innerHTML = parts.join(" &nbsp; ");
}

function renderVoucherWps(w) {
  const el = $("#vWps");
  if (!w) { el.innerHTML = '<span class="tagline">not loaded</span>'; return; }
  const parts = ["2.4g", "5g"].map(b => {
    const s = w[b] || {};
    if (s.error) return `<b>${b}</b> error: ${esc(s.error)}`;
    return `<b>${b}</b> ` + (s.on
      ? '<span class="badge yellow">ON, gate not enforced</span>'
      : '<span class="badge green">off</span>');
  });
  el.innerHTML = parts.join(" &nbsp; ");
}

async function voucherAction(path, body, label) {
  const out = $("#vEnfOut");
  out.hidden = false;
  out.textContent = label + ": sending…";
  try {
    const d = await api(path, body ? {method: "POST", body: JSON.stringify(body)} : {method: "POST"});
    out.textContent = label + ": " + JSON.stringify(d);
    toast(label + " OK");
  } catch (err) {
    out.textContent = label + " FAILED: " + err.message;
    toast(label + " failed: " + err.message);
  }
  pollVouchers();
}

$("#btnVWps").addEventListener("click", () =>
  voucherAction("/api/voucher/wps", null, "WPS off"));
// Two-step arm/confirm: JS confirm() is unreliable on Android WebView
// (may return false/undefined without showing anything), so the button
// itself arms first and executes on a second click within 4 s.
function armConfirm(btn, armLabel, execLabel, fn) {
  if (btn.dataset.armed === "1") {
    btn.dataset.armed = "";
    btn.textContent = execLabel;
    btn.classList.remove("danger");
    fn();
    return;
  }
  btn.dataset.armed = "1";
  btn.textContent = armLabel;
  btn.classList.add("danger");
  setTimeout(() => {
    if (btn.dataset.armed === "1") {
      btn.dataset.armed = "";
      btn.textContent = execLabel;
      btn.classList.remove("danger");
    }
  }, 4000);
}

$("#btnVCapOn").addEventListener("click", () =>
  armConfirm($("#btnVCapOn"), "Sure? cuts everyone at 0", "Enable data cap", () =>
    voucherAction("/api/voucher/pool", {enable: true}, "Enable cap")));
$("#btnVCapOff").addEventListener("click", () =>
  voucherAction("/api/voucher/pool", {enable: false}, "Disable cap"));

async function portalAction(path, body, label) {
  const out = $("#vPortalOut");
  out.hidden = false;
  out.textContent = label + ": sending…";
  try {
    const d = await api(path, body ? {method: "POST", body: JSON.stringify(body)} : {method: "POST"});
    out.textContent = label + ": " + JSON.stringify(d);
    toast(label + " OK");
  } catch (err) {
    out.textContent = label + " FAILED: " + err.message;
    toast(label + " failed: " + err.message);
  }
  pollVouchers();
}
$("#btnPortalOn").addEventListener("click", () =>
  armConfirm($("#btnPortalOn"), "Sure? unclaimed devices lose internet",
    "Arm portal", () =>
      portalAction("/api/portal/enforce", {enabled: true}, "Arm portal")));
$("#btnPortalOff").addEventListener("click", () =>
  portalAction("/api/portal/enforce", {enabled: false}, "Disarm portal"));

function renderVoucherPool(p) {
  $("#vpPurchased").textContent = fmtGB(p.purchased_mb);
  $("#vpUsed").textContent = fmtGB(p.used_total_mb);
  $("#vpRemaining").textContent = p.remaining_mb == null ? "…" : fmtGB(p.remaining_mb);
  $("#vpRemainingSub").textContent = p.planned_limit_mb == null
    ? "redeem a code to anchor the pool"
    : `cap ${fmtGB(p.planned_limit_mb)} = baseline ${fmtGB(p.baseline_mb)} + purchased ${fmtGB(p.purchased_mb)} + grace ${fmtGB(p.grace_mb)}`;
  const r = p.router || {};
  const cap = $("#vpCap"), capSub = $("#vpCapSub");
  if (r.error) { cap.textContent = "…"; capSub.textContent = "router: " + r.error; }
  else if (r.limitSwitch == null) { cap.textContent = "…"; capSub.textContent = "router unreachable"; }
  else if (r.limitSwitch === "1") {
    cap.textContent = r.limitSize;
    capSub.textContent = `ON · unit ${r.flow_limit_unit || "?"} · billing day ${r.startDate || "?"}`;
  } else {
    cap.textContent = "off";
    capSub.textContent = `limitSwitch=0 · billing day ${r.startDate || "?"}`;
  }
}

function renderVoucherGate(g) {
  const el = $("#vGate");
  if (!g) { el.innerHTML = '<div class="empty">gate state not loaded</div>'; return; }
  el.innerHTML = ["2.4g", "5g"].map(b => {
    const s = g[b] || {};
    if (s.error) return `<div style="margin:6px 0"><b>${b}</b>, error: ${esc(s.error)}</div>`;
    const mode = s.mode || "close";
    const badge = mode === "close" ? '<span class="badge gray">filter off</span>'
      : mode === "deny" ? '<span class="badge red">deny list</span>'
      : '<span class="badge green">allow list</span>';
    const macs = (s.macs || []).map(m => `<span class="mono" style="font-size:.72rem">${esc(m)}</span>`).join("  ")
      || '<span class="tagline">empty</span>';
    return `<div style="display:flex;gap:10px;align-items:center;margin:6px 0;flex-wrap:wrap"><b style="width:44px">${b}</b>${badge} ${macs}</div>`;
  }).join("");
}

function renderVoucherRevenue(rev) {
  const fmtN = n => "₦" + Number(n || 0).toLocaleString();
  const el = $("#vpRevMonth"), sub = $("#vpRevSub");
  if (el) el.textContent = fmtN(rev.month_ngn);
  if (sub) sub.textContent = `today ${fmtN(rev.today_ngn)} · total ${fmtN(rev.total_ngn)} (${rev.sold_count || 0} sold)`;
}

function renderVoucherTable(list) {
  $("#vCountTag").textContent = `${list.length} code(s)`;
  $("#vTable tbody").innerHTML = list.map(v => {
    const badge = v.status === "claimed" ? '<span class="badge green">claimed</span>'
      : v.status === "revoked" ? '<span class="badge gray">revoked</span>'
      : v.status === "expired" ? '<span class="badge gray">expired</span>'
      : '<span class="badge yellow">active</span>';
    const dev = v.mac ? `<span class="mono" style="font-size:.72rem">${esc(v.mac)}</span>` : "…";
    const metaNote = [v.note, v.price_ngn ? "₦" + Number(v.price_ngn).toLocaleString() : "", v.validity_days ? v.validity_days + "d" : ""].filter(Boolean).join(" · ");
    const qrBtn = `<button class="btn xs" data-vqr="${esc(v.code)}" title="QR & WhatsApp card">QR / Share</button>`;
    const revokeBtn = v.status === "active"
      ? `<button class="btn xs warn" data-vrevoke="${esc(v.code)}">Revoke</button>` : "";
    const delBtn = `<button class="btn xs danger" data-vdel="${esc(v.code)}">Delete</button>`;
    return `<tr>
      <td class="mono"><b>${esc(v.code)}</b></td>
      <td class="right">${fmtGB(v.quota_mb)}</td>
      <td>${badge}</td>
      <td>${dev}</td>
      <td>${v.claimed_at ? fmtDT(v.claimed_at) : "…"}</td>
      <td>${esc(metaNote)}</td>
      <td class="right"><div class="act-row">${qrBtn}${revokeBtn}${delBtn}</div></td></tr>`;
  }).join("") || '<tr><td colspan="7"><div class="empty">no codes yet, generate some above</div></td></tr>';
}

const _vPresets = $("#vPresets");
if (_vPresets) {
  _vPresets.addEventListener("click", e => {
    const p = e.target.closest(".preset-pill");
    if (!p) return;
    $("#vQuota").value = p.dataset.gb;
    if ($("#vDays")) $("#vDays").value = p.dataset.days;
    if ($("#vPrice")) $("#vPrice").value = p.dataset.price;
    $("#vNote").value = p.dataset.note;
    toast(`Preset applied: ${p.dataset.note}`);
  });
}

$("#btnVGen").addEventListener("click", async () => {
  try {
    const d = await api("/api/vouchers", {method: "POST", body: JSON.stringify({
      count: +$("#vCount").value || 1,
      quota_gb: +$("#vQuota").value || 20,
      validity_days: $("#vDays") ? (+$("#vDays").value || 0) : 0,
      price_ngn: $("#vPrice") ? (+$("#vPrice").value || 0) : 0,
      note: $("#vNote").value})});
    const out = $("#vCodesOut");
    out.hidden = false;
    const priceTag = d.price_ngn ? ` · ₦${Number(d.price_ngn).toLocaleString()}` : "";
    out.innerHTML = `<b>${d.codes.length} code(s) · ${fmtGB(d.quota_mb)} each${priceTag}</b><br>` +
      d.codes.map(c => `<span class="mono">${esc(c)}</span>`).join(" · ") +
      ` <button class="btn xs" id="btnVCopy">Copy</button>` +
      (d.codes.length === 1 ? ` <button class="btn xs primary" data-vqr="${esc(d.codes[0])}">Open QR Card</button>` : "");
    const copyBtn = $("#btnVCopy");
    if (copyBtn) copyBtn.onclick = () => {
      navigator.clipboard.writeText(d.codes.join("\n")).then(() => toast("Codes copied"));
    };
    toast(`Generated ${d.codes.length} code(s)`);
    pollVouchers();
  } catch (err) { toast("Failed: " + err.message); }
});

$("#btnVClaim").addEventListener("click", async () => {
  const code = $("#vClaimCode").value.trim();
  if (!code) { toast("Enter a code"); return; }
  try {
    const d = await api("/api/voucher/claim", {method: "POST",
      body: JSON.stringify({code, mac: $("#vClaimDev").value || null})});
    toast(`Redeemed → ${fmtGB(d.claim.quota_mb)} pooled for ${d.claim.mac}`);
    $("#vClaimCode").value = "";
    pollVouchers();
  } catch (err) { toast("Failed: " + err.message); }
});

document.addEventListener("click", async e => {
  const rev = e.target.closest("button[data-vrevoke]");
  if (rev) {
    try {
      await api(`/api/vouchers/${rev.dataset.vrevoke}/revoke`, {method: "POST"});
      toast("Code revoked");
      pollVouchers();
    } catch (err) { toast("Failed: " + err.message); }
    return;
  }
  const del = e.target.closest("button[data-vdel]");
  if (del) {
    try {
      await api(`/api/vouchers/${del.dataset.vdel}`, {method: "DELETE"});
      toast("Voucher code deleted");
      pollVouchers();
    } catch (err) { toast("Failed: " + err.message); }
    return;
  }
  const devDel = e.target.closest("button[data-vdevdel]");
  if (devDel) {
    try {
      await api(`/api/voucher/devices/${devDel.dataset.vdevdel}`, {method: "DELETE"});
      toast("Voucher device removed");
      pollVouchers();
    } catch (err) { toast("Failed: " + err.message); }
  }
});

const _btnVClearAll = $("#btnVClearAll");
if (_btnVClearAll) {
  _btnVClearAll.addEventListener("click", () =>
    armConfirm(_btnVClearAll, "Tap again to delete ALL codes & devices", "Clear all codes & devices", async () => {
      try {
        await api("/api/vouchers/clear", {method: "POST"});
        toast("All voucher codes and devices cleared");
        pollVouchers();
      } catch (err) { toast("Failed: " + err.message); }
    }));
}
const _btnVDevClear = $("#btnVDevClear");
if (_btnVDevClear) {
  _btnVDevClear.addEventListener("click", () =>
    armConfirm(_btnVDevClear, "Tap again to clear ALL voucher devices", "Clear all devices", async () => {
      try {
        await api("/api/voucher/devices/clear", {method: "POST"});
        toast("All voucher devices cleared");
        pollVouchers();
      } catch (err) { toast("Failed: " + err.message); }
    }));
}

/* rank cache fed from /api/sites.clients (device names joined server-side) */
let RANK = [];
async function pollSites() {
  try {
    const d = await api(`/api/sites?hours=${$("#sitesHours").value}`);
    RANK = d.ranking || [];
    if (visibleTabIs("devices")) renderRank();
    renderSites(d);
  } catch { /* transient */ }
}
function renderRank() {
  const rows = RANK.slice(0, 6).map(r => ({
    name: r.hostname || "unknown",
    sub: r.client_ip,
    value: r.hits,
  }));
  leaderboard($("#devRankList"), rows, v => v + " lookups");
}
function renderSites(d) {
  const c = d.clients || [], dom = d.domains || [];
  $("#siteClientTable tbody").innerHTML = c.map(r =>
    `<tr><td><b>${esc(r.hostname || "unknown device")}</b><br><span class="tagline mono">${esc(r.client_ip)}</span></td>
     <td class="right"><b>${r.hits}</b></td><td class="right">${r.domains}</td></tr>`)
    .join("") || '<tr><td colspan="3"><div class="empty">No lookups logged yet in this window</div></td></tr>';
  $("#siteDomTable tbody").innerHTML = dom.map(r =>
    `<tr><td class="mono">${esc(r.domain)}</td><td class="right"><b>${r.hits}</b></td>
     <td class="right">${r.clients}</td><td class="right tagline">${ago(r.last_seen)}</td></tr>`)
    .join("") || '<tr><td colspan="4"><div class="empty">No domains yet, see the notice above ⤴</div></td></tr>';
  const rules = d.url_rules || [];
  $("#siteRules").className = rules.length ? "" : "empty";
  $("#siteRules").innerHTML = rules.length
    ? rules.map(r => `<span class="badge ${r.enabled ? "red" : "gray"}" style="margin:2px">${esc(r.url)}${r.enabled ? "" : " (off)"}</span>`).join(" ")
    : "router URL filter has no entries";
}

/* ---------------------------------------------------------------- dns cfg */
async function pollDnscfg() {
  try {
    const d = await api("/api/dnscfg");
    $("#dnsEnable").checked = !!d.enabled;
    $("#dnsPort").textContent = d.port || 5353;
    const pointed = !!d.dns_pointed_at_app;
    const idx = pointed ? "✓" : "•";
    $("#dnsStatus").innerHTML =
      `This PC on the LAN: <b class="mono">${esc(d.myIp || "?")}</b><br>` +
      `Router DHCP DNS: <b class="mono">${esc(d.router_dns_main || "?")}</b>` +
      (d.router_dns_vice ? ` (backup ${esc(d.router_dns_vice)})` : "") + "<br>" +
      (pointed
        ? `<span class="badge green">${idx} pointed at this app</span>, devices pick it up as DHCP leases renew (toggle Wi-Fi on a device for an instant refresh).`
        : `<span class="badge yellow">${idx} router DNS is ${d.router_dns_main || "not set"}</span>, per-device site tracking needs the one-click connect.`);
    $("#btnDnsRestore").disabled = !pointed && !d.router_dns_main;
  } catch { /* transient */ }
}
$("#dnsEnable").addEventListener("change", async e => {
  try {
    await api("/api/dnscfg", {method: "POST", body: JSON.stringify({enabled: e.target.checked})});
    toast(e.target.checked ? "DNS logging running" : "DNS logging stopped");
  } catch (err) { toast("Failed: " + err.message); }
  pollDnscfg();
});
async function dnsRouter(mode) {
  const btn = mode === "app" ? $("#btnDnsPoint") : $("#btnDnsRestore");
  btn.disabled = true;
  btn.classList.add("primary");
  try {
    const d = await api("/api/dnscfg/router", {method: "POST", body: JSON.stringify({mode})});
    if (d.ok) toast(d.message || "Router DNS updated ✓", 5000);
    else toast("Router refused: " + JSON.stringify(d.router_resp?.message || d.error || ""), 6000);
  } catch (err) { toast("Failed: " + err.message, 6000); }
  btn.classList.remove("primary");
  btn.disabled = false;
  pollDnscfg();
}
$("#btnDnsPoint").onclick = () => dnsRouter("app");
$("#btnDnsRestore").onclick = () => dnsRouter("default");

/* ---------------------------------------------------------------- speed */
const speedRunning = () => !!(S.speedState && S.speedState.running);
let SPEED = {};
async function pollSpeed(silent) {
  try {
    const d = await api("/api/speedtest");
    S.speedState = d; SPEED = d;
    const st = d.running ? d.phase : (d.last ? "done" : "idle");
    $("#stStatus").textContent = d.running ? `⏳ ${d.phase}, uses your data while running` :
      d.last ? `last test ${fmtDT(d.last.ts)}` : "idle";
    $("#stBar").style.width = d.running ? "50%" : d.last ? "100%" : "0%";
    if (d.last && !d.running) {
      $("#stDownVal").textContent = fmtMbp(d.last.down_mbps);
      $("#stUpVal").textContent = d.last.up_mbps ? fmtMbp(d.last.up_mbps) : "skipped";
      $("#stPing").textContent = d.last.ping_ms != null ? Math.round(d.last.ping_ms) + " ms" : "…";
    }
    $("#stAvg").textContent = d.avg_down ? fmtMbp(d.avg_down) + " Mbps" : "…";
    $("#stAvgUp").textContent = d.avg_up ? "avg up " + fmtMbp(d.avg_up) + " Mbps" : `${d.count || 0} tests stored`;
    $("#stHistory tbody").innerHTML = (d.history || []).map(r =>
      `<tr><td>${fmtDT(r.ts)}</td><td class="right"><b>${fmtMbp(r.down_mbps)}</b></td>
       <td class="right">${r.up_mbps ? fmtMbp(r.up_mbps) : "…"}</td>
       <td class="right">${r.ping_ms != null ? Math.round(r.ping_ms) : "…"}</td>
       <td class="right tagline">${r.bytes_used ? fmtGB(r.bytes_used / 1024) : "…"}</td></tr>`)
      .join("") || '<tr><td colspan="5"><div class="empty">no tests yet, press ▶ Run test</div></td></tr>';
  } catch (e) { if (!silent) console.warn(e); }
}
$("#btnSpeed").onclick = async () => {
  const btn = $("#btnSpeed");
  btn.disabled = true; btn.textContent = "Starting…";
  try {
    await api("/api/speedtest/run", {method: "POST", body: JSON.stringify({
      size_mb: +$("#stDown").value, up_mb: +$("#stUp").value})});
    toast("Speed test running, data is being consumed");
    pollSpeed(true);
  } catch (err) { toast("Failed: " + err.message); }
  btn.disabled = false; btn.textContent = "▶ Run test";
};

/* ---------------------------------------------------------------- alerts */
async function pollAlerts() {
  try {
    const d = await api("/api/alerts");
    const a = d.alerts || [];
    $("#alertsList").innerHTML = a.map(x =>
      `<div style="display:flex;gap:12px;align-items:flex-start;padding:13px 4px;border-bottom:1px solid var(--line);
        ${x.read ? "" : "background:var(--panel2)"}">
        <span class="badge ${x.level === "warning" ? "yellow" : x.level === "danger" ? "red" : "gray"}">${esc(x.level || "info")}</span>
        <div style="flex:1"><b style="font-size:.9rem">${esc(x.title)}</b>
          <div class="tagline" style="margin-top:2px">${esc(x.detail || "")}</div></div>
        <span class="tagline" style="white-space:nowrap">${ago(x.ts)}</span></div>`)
      .join("") || '<div class="empty">no alerts, all quiet 🎉</div>';
    pollAlertBadge();
  } catch { /* transient */ }
}
async function pollAlertBadge() {
  try {
    const d = await api("/api/alerts");
    const unread = (d.alerts || []).filter(x => !x.read).length;
    const b = $("#navAlertBadge");
    b.hidden = !unread;
    b.textContent = unread > 99 ? "99+" : unread;
  } catch { /* transient */ }
}
$("#btnAlertsRead").onclick = async () => {
  await api("/api/alerts/read", {method: "POST"});
  pollAlerts();
  pollAlertBadge();
};

/* ---------------------------------------------------------------- settings */
function renderResetNote() {
  const s = S.lastStatus;
  $("#resetNote").textContent = s?.since_reset
    ? `Last reset ${fmtDT(s.since_reset.ts)} · used since: ${fmtG(s.since_reset.gb)}`
    : "Never reset in this app";
}
$("#resetBtn").onclick = async () => {
  const b = $("#resetBtn");
  if (!confirm("Reset the usage counter so it counts from now?\nThe router's own statistics are cleared when the firmware allows it.")) return;
  b.disabled = true; b.textContent = "Resetting…";
  try {
    const d = await api("/api/usage/reset", {method: "POST"});
    toast(d.firmware?.ok
      ? "✓ Router counters cleared, counting from 0 now"
      : "Reset baseline saved, counting from now", 5000);
    renderResetNote(); pollStatus(); pollUsage();
  } catch (err) { toast("Failed: " + err.message); }
  b.disabled = false; b.textContent = "↺ Reset usage from now";
};
$("#btnChangePw").onclick = async () => {
  const pw = $("#newPw").value;
  if (!pw) { $("#pwErr").textContent = "Type the new router password first"; return; }
  $("#pwErr").textContent = "";
  try {
    await api("/api/changepw", {method: "POST", body: JSON.stringify({password: pw})});
    $("#newPw").value = "";
    toast("Router password updated ✓");
  } catch (err) { $("#pwErr").textContent = err.message; }
};
$$(".eye").forEach(b => b.onclick = () => {
  const inp = b.parentElement.querySelector("input");
  inp.type = inp.type === "password" ? "text" : "password";
});
$("#btnRawLoad").onclick = async () => {
  try {
    const d = await api(`/api/raw?name=${$("#rawName").value}`);
    let body = null;
    try { body = JSON.stringify(JSON.parse(d.body), null, 1).replace(/\{"cmd"/g, "\n{\"cmd\""); }
    catch { body = d.body; }
    $("#rawPre").textContent = body || "(empty)";
  } catch (err) { $("#rawPre").textContent = "load failed: " + err.message; }
};
$("#btnLogout").onclick = async () => {
  try { await api("/api/logout", {method: "POST"}); } catch {}
  location.reload();
};

/* seg control helpers */
function autoType(group, type) {
  const seg = $(`.seg[data-charts="${group}"]`);
  if (!seg) return;
  $$("button", seg).forEach(b => b.classList.toggle("active", b.dataset.ctype === type));
  if (group === "usage") { S.usageType = type; localStorage.setItem("odu.usageType", type); }
  else { S.ratesType = type; localStorage.setItem("odu.ratesType", type); }
}
$$(".seg[data-charts]").forEach(seg => {
  seg.querySelectorAll("button").forEach(b => b.onclick = () => {
    seg.querySelectorAll("button").forEach(x => x.classList.remove("active"));
    b.classList.add("active");
    if (seg.dataset.charts === "usage") {
      S.usageType = b.dataset.ctype;
      localStorage.setItem("odu.usageType", S.usageType);
      pollUsage();
    } else {
      S.ratesType = b.dataset.ctype;
      localStorage.setItem("odu.ratesType", S.ratesType);
      pollRates();
    }
  });
});
// restore chosen chart types from storage
$$('[data-charts="usage"] button').forEach(b => b.classList.toggle("active", b.dataset.ctype === S.usageType));
$$('[data-charts="rates"] button').forEach(b => b.classList.toggle("active", b.dataset.ctype === S.ratesType));
$("#usageRange").onchange = e => {
  S.usageHours = e.target.value;
  // long windows (whole month, whole install) read best as a line
  if (S.usageHours === "month" || S.usageHours === "install")
    autoType("usage", "line");
  pollUsage();
};
$("#ratesRange").onchange = e => { S.ratesMinutes = +e.target.value; pollRates(); };
$("#sitesHours").onchange = () => pollSites();

/* ---------------------------------------------------------------- refresh all & boot */
function refreshAll() {
  pollStatus(); pollUsage(); pollRates(); pollDevices(); pollSites(); pollDnscfg();
  pollAlertBadge(); pollSpeed(true); renderResetNote();
}
boot();


/* ================================================================
   v2.1 FEATURES: Budget Forecast · Device Edit/Pause/Schedule
                  Voucher QR Cards · Signal Placement & Outages
   ================================================================ */

/* ------------------------------------------- Data Budget & Forecast */
function renderBudgetCard(b) {
  if (!b) return;
  const bar = $("#budgetBar"), badge = $("#budgetStatusBadge");
  if ($("#bDailyAvg")) $("#bDailyAvg").textContent = b.daily_avg_gb ? `${b.daily_avg_gb.toFixed(1)} GB/day` : "0 GB/day";
  if ($("#bProjected")) $("#bProjected").textContent = b.projected_gb ? `${b.projected_gb.toFixed(1)} GB` : "…";
  if ($("#bDaysPace")) $("#bDaysPace").textContent = b.days_left_pace != null ? `${b.days_left_pace} days` : "—";
  if ($("#bDaysCycle")) $("#bDaysCycle").textContent = `${b.days_left_cycle} days`;
  if (b.plan_gb > 0 && b.pct_used != null) {
    if (bar) bar.style.width = Math.min(100, b.pct_used).toFixed(1) + "%";
    if (badge) {
      badge.className = "badge " + (b.pct_used >= 90 ? "red" : b.on_track ? "green" : "yellow");
      badge.textContent = b.on_track
        ? `${b.pct_used.toFixed(0)}% of ${b.plan_gb} GB · On track`
        : `${b.pct_used.toFixed(0)}% of ${b.plan_gb} GB · Over pace`;
    }
  } else {
    if (bar) bar.style.width = "0%";
    if (badge) { badge.className = "badge gray"; badge.textContent = "Set plan in Settings"; }
  }
}

async function loadBudgetForm() {
  try {
    const b = await api("/api/budget");
    renderBudgetCard(b);
    if ($("#setPlanGb")) $("#setPlanGb").value = b.custom_plan_gb || "";
    if ($("#setResetDay")) $("#setResetDay").value = b.reset_day || 1;
    if ($("#setSpikeGb")) $("#setSpikeGb").value = b.daily_spike_gb || "";
    const thrs = b.thresholds || [50, 75, 90];
    if ($("#chkThr50")) $("#chkThr50").checked = thrs.includes(50);
    if ($("#chkThr75")) $("#chkThr75").checked = thrs.includes(75);
    if ($("#chkThr90")) $("#chkThr90").checked = thrs.includes(90);
  } catch { /* transient */ }
}

const _btnBudgetSave = $("#btnBudgetSave");
if (_btnBudgetSave) {
  _btnBudgetSave.addEventListener("click", async () => {
    const thresholds = [];
    if ($("#chkThr50") && $("#chkThr50").checked) thresholds.push(50);
    if ($("#chkThr75") && $("#chkThr75").checked) thresholds.push(75);
    if ($("#chkThr90") && $("#chkThr90").checked) thresholds.push(90);
    try {
      const b = await api("/api/budget", {
        method: "POST",
        body: JSON.stringify({
          plan_gb: parseFloat($("#setPlanGb").value) || 0,
          reset_day: parseInt($("#setResetDay").value, 10) || 1,
          daily_spike_gb: parseFloat($("#setSpikeGb").value) || 0,
          thresholds,
        }),
      });
      renderBudgetCard(b);
      toast("Data budget saved");
    } catch (err) { toast("Failed: " + err.message); }
  });
}

/* ---------------------------------- Device Edit / Pause / Schedule */
let _editMac = null;
function openDevModal(mac) {
  const dev = (S.devices || []).find(x => x.mac === mac);
  if (!dev) return;
  _editMac = mac;
  $("#devModalTitle").textContent = `Manage · ${devDisplayName(dev)}`;
  $("#devNickInput").value = dev.nickname || "";
  $("#devCatInput").value = dev.category || "";
  const sc = dev.schedule || {enabled: false, start: "22:00", end: "06:00"};
  $("#devSchedOn").checked = !!sc.enabled;
  $("#devSchedStart").value = sc.start || "22:00";
  $("#devSchedEnd").value = sc.end || "06:00";
  $("#devModal").hidden = false;
}
function closeDevModal() { $("#devModal").hidden = true; _editMac = null; }
$("#devModalClose")?.addEventListener("click", closeDevModal);
$("#devModalCancel")?.addEventListener("click", closeDevModal);
$("#devModal")?.addEventListener("click", e => { if (e.target === $("#devModal")) closeDevModal(); });

$("#devModal")?.addEventListener("click", async e => {
  const pb = e.target.closest("button[data-pause]");
  if (!pb || !_editMac) return;
  const val = pb.dataset.pause;
  try {
    if (val === "lift") {
      await api(`/api/devices/${_editMac}/softcut`, {method: "POST", body: JSON.stringify({softcut: false})});
      toast("Soft cut pause lifted");
    } else {
      await api(`/api/devices/${_editMac}/softcut`, {method: "POST", body: JSON.stringify({softcut: true, duration_min: val})});
      toast(val === "morning" ? "Device paused until 6:00 AM" : `Device paused for ${val} min`);
    }
    pollDevices();
  } catch (err) { toast("Failed: " + err.message); }
});

$("#devModalSave")?.addEventListener("click", async () => {
  if (!_editMac) return;
  try {
    await api(`/api/devices/${_editMac}/profile`, {
      method: "POST",
      body: JSON.stringify({
        nickname: $("#devNickInput").value.trim(),
        category: $("#devCatInput").value,
      }),
    });
    await api(`/api/devices/${_editMac}/schedule`, {
      method: "POST",
      body: JSON.stringify({
        enabled: $("#devSchedOn").checked,
        start: $("#devSchedStart").value || "22:00",
        end: $("#devSchedEnd").value || "06:00",
      }),
    });
    toast("Device settings saved");
    closeDevModal();
    pollDevices();
  } catch (err) { toast("Failed: " + err.message); }
});

/* ------------------------------------- Shareable Voucher QR Card */
let _qrShareText = "";
function openVoucherQrModal(code) {
  const v = (S.vouchers || []).find(x => x.code === code) || {code, quota_mb: 0, price_ngn: 0, validity_days: 0, note: ""};
  const base = S.portalUrl || (location.origin + "/");
  const url = `${base.replace(/\/$/, "")}/?code=${encodeURIComponent(v.code)}`;
  $("#vQrCode").textContent = v.code;
  const lines = [];
  if (v.quota_mb) lines.push(`<b>Data:</b> ${fmtGB(v.quota_mb)}`);
  if (v.validity_days) lines.push(`<b>Valid:</b> ${v.validity_days} day(s)`);
  if (v.price_ngn) lines.push(`<b>Price:</b> ₦${Number(v.price_ngn).toLocaleString()}`);
  if (v.note) lines.push(`<b>Plan:</b> ${esc(v.note)}`);
  lines.push(`<span class="tagline">Connect to Wi-Fi &amp; scan QR or enter code at ${esc(base)}</span>`);
  $("#vQrMeta").innerHTML = lines.join("<br>");
  $("#vQrSvg").innerHTML = typeof window.oduQrSvg === "function" ? window.oduQrSvg(url, 176) : "";
  const plainParts = [
    `📶 *ODU Wi-Fi Voucher*`,
    `Code: *${v.code}*`,
    v.quota_mb ? `Data: ${fmtGB(v.quota_mb)}` : "",
    v.validity_days ? `Validity: ${v.validity_days} day(s)` : "",
    v.price_ngn ? `Price: ₦${Number(v.price_ngn).toLocaleString()}` : "",
    `Claim link (on Wi-Fi): ${url}`,
  ].filter(Boolean);
  _qrShareText = plainParts.join("\n");
  $("#vQrWa").href = "https://wa.me/?text=" + encodeURIComponent(_qrShareText);
  $("#vQrModal").hidden = false;
}
function closeQrModal() { $("#vQrModal").hidden = true; }
$("#vQrClose")?.addEventListener("click", closeQrModal);
$("#vQrModal")?.addEventListener("click", e => { if (e.target === $("#vQrModal")) closeQrModal(); });
$("#vQrCopyMsg")?.addEventListener("click", () => saveText2(_qrShareText, "Voucher message copied"));
$("#vQrPrint")?.addEventListener("click", () => {
  const w = window.open("", "_blank", "width=420,height=520");
  if (!w) { window.print(); return; }
  w.document.write(`<!doctype html><html><head><title>ODU Voucher</title><style>body{font-family:sans-serif;padding:24px;text-align:center}.code{font-family:monospace;font-size:28px;font-weight:700;letter-spacing:2px;margin:12px 0}</style></head><body><h2>ODU Wi-Fi Voucher</h2>${$("#vQrSvg").innerHTML}<div class="code">${esc($("#vQrCode").textContent)}</div><div>${$("#vQrMeta").innerHTML}</div><script>window.onload=()=>window.print()</script></body></html>`);
  w.document.close();
});
document.addEventListener("click", e => {
  const qb = e.target.closest("button[data-vqr]");
  if (qb) openVoucherQrModal(qb.dataset.vqr);
});

/* ------------------------------------ Signal Placement & Outages */
let _sigFastTimer = null;
function rsrpToPct(dbm) {
  if (dbm == null || isNaN(dbm)) return 0;
  return Math.max(0, Math.min(100, ((dbm - (-120)) / 60) * 100));
}
function fmtDurS(s) {
  s = Math.max(0, Math.round(s || 0));
  if (s < 60) return s + "s";
  if (s < 3600) return Math.floor(s / 60) + "m " + (s % 60) + "s";
  return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m";
}
async function pollSignal() {
  try {
    const d = await api("/api/signal?hours=24");
    const c = d.current || {};
    $("#sigRsrp").textContent = c.rsrp != null ? `${c.rsrp} dBm` : "—";
    const qMap = {excellent: ["green", "Excellent"], good: ["green", "Good"], fair: ["yellow", "Fair"], poor: ["red", "Poor"], unknown: ["gray", "Waiting"]};
    const [qCls, qLbl] = qMap[c.quality] || qMap.unknown;
    $("#sigQualBadge").className = "badge " + qCls;
    $("#sigQualBadge").textContent = qLbl;
    $("#sigMeta").textContent = [
      c.net_type,
      c.band,
      c.pci ? `PCI ${c.pci}` : "",
      c.lte_rsrp != null ? `LTE ${c.lte_rsrp} dBm` : "",
      c.operator,
      c.level != null ? `bars ${c.level}/5` : "",
    ].filter(Boolean).join(" · ");
    $("#sigFill").style.width = rsrpToPct(c.rsrp).toFixed(1) + "%";
    const pm = $("#sigPeakMark");
    if (d.peak_rsrp != null) {
      pm.style.display = "block";
      pm.style.left = `calc(${rsrpToPct(d.peak_rsrp).toFixed(1)}% - 2px)`;
      $("#sigPeakVal").textContent = `${d.peak_rsrp} dBm`;
    } else {
      pm.style.display = "none";
      $("#sigPeakVal").textContent = "—";
    }
    $("#sigSinr").textContent = c.sinr != null ? `${c.sinr} dB` : "—";
    $("#sigRsrq").textContent = c.rsrq != null ? `${c.rsrq} dB` : "—";
    $("#sigUptime").textContent = `${(d.uptime_24h ?? 100).toFixed(2)}%`;
    $("#sigTip").textContent = c.tip || "";

    const series = (d.series || []).filter(r => r.rsrp != null).map(r => ({
      ts: r.ts, v: Math.max(0, r.rsrp + 130), label: fmtT(r.ts),
    }));
    chart($("#sigChart"), {
      type: "line", series, unit: "dBm", height: 190, color: "#10b981",
      fmt: v => (v - 130).toFixed(0) + " dBm",
    });

    const outs = d.outages || [];
    $("#outageCountTag").textContent = `${outs.length} drop(s)`;
    $("#outageTable tbody").innerHTML = outs.map(o => `<tr>
      <td>${fmtDT(o.started_at)}</td>
      <td class="mono">${fmtDurS(o.duration_s)}</td>
      <td>${esc(o.reason || "Connection lost")}</td>
      <td>${o.ongoing ? '<span class="badge red">ongoing</span>' : '<span class="badge green">recovered</span>'}</td>
    </tr>`).join("") || '<tr><td colspan="4"><div class="empty">no outages recorded — 100% solid link</div></td></tr>';
  } catch { /* transient */ }
}

$("#btnSigPeakReset")?.addEventListener("click", async () => {
  try { await api("/api/signal/peak/reset", {method: "POST"}); toast("Peak hold reset"); pollSignal(); }
  catch (err) { toast("Failed: " + err.message); }
});
$("#sigFastAlign")?.addEventListener("change", e => {
  if (_sigFastTimer) { clearInterval(_sigFastTimer); _sigFastTimer = null; }
  if (e.target.checked) {
    pollSignal();
    _sigFastTimer = setInterval(() => {
      if (!document.hidden && visibleTabIs("signal")) pollSignal();
    }, 2000);
    toast("Live 2s alignment mode ON");
  }
});


/* ------------------------------------------- PC In-App Auto-Updater */
let _updPollTmr = null;
async function runInAppUpdate(opts) {
  const { btn, statusEl, progWrap, progBar, spinBar } = opts;
  if (btn) btn.disabled = true;
  if (spinBar) spinBar.hidden = true;
  if (progWrap) progWrap.hidden = false;
  if (progBar) progBar.style.width = "4%";
  if (statusEl) statusEl.textContent = "Starting download…";
  try {
    const start = await fetch("/api/update/install", { method: "POST" });
    const sd = await start.json().catch(() => ({}));
    if (!start.ok || !sd.ok) {
      if (statusEl) statusEl.textContent = sd.error || "Could not start update";
      if (btn) btn.disabled = false;
      return;
    }
    if (_updPollTmr) clearInterval(_updPollTmr);
    _updPollTmr = setInterval(async () => {
      try {
        const r = await fetch("/api/update/status");
        const st = await r.json();
        if (progBar) progBar.style.width = Math.max(4, st.progress || 0) + "%";
        if (st.state === "downloading") {
          const mb = st.total_mb ? ` (${st.downloaded_mb} / ${st.total_mb} MB)` : "";
          if (statusEl) statusEl.textContent = `Downloading ${st.asset || "update"}… ${st.progress || 0}%${mb}`;
        } else if (st.state === "launching" || st.state === "done") {
          clearInterval(_updPollTmr);
          if (statusEl) statusEl.textContent = st.message || "Installer launched!";
          if (btn) { btn.textContent = "✓ Installer launched"; btn.disabled = true; }
          toast(st.message || "Update installer launched");
        } else if (st.state === "error") {
          clearInterval(_updPollTmr);
          if (statusEl) statusEl.textContent = st.error || st.message || "Update failed";
          if (btn) btn.disabled = false;
        }
      } catch { /* transient */ }
    }, 600);
  } catch (err) {
    if (statusEl) statusEl.textContent = "Network error: " + err.message;
    if (btn) btn.disabled = false;
  }
}

$("#updAutoBtn")?.addEventListener("click", () => runInAppUpdate({
  btn: $("#updAutoBtn"),
  statusEl: $("#updStatus"),
  progWrap: $("#updProgWrap"),
  progBar: $("#updProgBar"),
  spinBar: $("#updSpinBar"),
}));

async function checkSettingsUpdate(manual) {
  const btn = $("#btnSetUpdCheck"), inst = $("#btnSetUpdInstall");
  const txt = $("#setUpdText"), bdg = $("#setUpdBadge");
  if (btn && manual) btn.disabled = true;
  try {
    const r = await fetch("/api/update/latest");
    const d = await r.json();
    if (bdg) {
      bdg.textContent = d.update_available
        ? `v${d.current_version} → v${d.latest_version}`
        : `v${d.current_version} · up to date`;
      bdg.className = "badge " + (d.update_available ? "yellow" : "green");
    }
    if (d.update_available) {
      if (txt) txt.textContent = `ODU Tracker v${d.latest_version} is available (${d.asset_name}${d.size_mb ? ", " + d.size_mb + " MB" : ""}). Click below to download and install in-app.`;
      if (inst) inst.hidden = !d.can_install_in_app;
    } else {
      if (txt) txt.textContent = d.error ? `Could not reach GitHub (${d.error}).` : `You're running the latest version (v${d.current_version}).`;
      if (inst) inst.hidden = true;
    }
  } catch {
    if (txt && manual) txt.textContent = "Could not check for updates (offline).";
  }
  if (btn && manual) btn.disabled = false;
}
$("#btnSetUpdCheck")?.addEventListener("click", () => checkSettingsUpdate(true));
$("#btnSetUpdInstall")?.addEventListener("click", () => runInAppUpdate({
  btn: $("#btnSetUpdInstall"),
  statusEl: $("#setUpdText"),
  progWrap: $("#setUpdProgWrap"),
  progBar: $("#setUpdProgBar"),
}));


/* ------------------------------------ Router Diagnostic (Unsupported Models) */
let _deskDiagReport = "";
$("#btnDiagRouter")?.addEventListener("click", async () => {
  const btn = $("#btnDiagRouter"), box = $("#diagBox"), st = $("#diagStatus");
  btn.disabled = true;
  btn.textContent = "Scanning router…";
  box.hidden = false;
  st.textContent = "Reading public router web UI (no password sent)…";
  try {
    const r = await fetch("/api/router/diagnose", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: "{}",
    });
    const d = await r.json();
    _deskDiagReport = d.report || "";
    $("#diagWa").href = d.whatsapp_url || "https://wa.me/2348118994701";
    const eps = (d.info && d.info.endpoints && d.info.endpoints.length) || 0;
    const scs = (d.info && d.info.scripts && d.info.scripts.length) || 0;
    st.textContent = d.ok
      ? `Scan complete (${scs} script(s), ${eps} API path(s) found). Send via WhatsApp or copy so we can add your router.`
      : `Could not reach router: ${(d.info && d.info.error) || d.error || "check connection"}`;
  } catch {
    st.textContent = "Scan failed — make sure this PC is connected to the router.";
  } finally {
    btn.disabled = false;
    btn.textContent = "Router not supported? Send Router Info";
  }
});
$("#diagCopy")?.addEventListener("click", () => {
  if (_deskDiagReport) saveText2(_deskDiagReport, "Router diagnostic report copied");
});
