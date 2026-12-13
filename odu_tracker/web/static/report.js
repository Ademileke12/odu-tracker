/* ODU Tracker - monthly report card.
 *
 * Draws a shareable PNG on a canvas: brand header, the month's data as one
 * big number, a daily bar chart, four stat tiles, the top device/domain
 * strip, and a footer carrying the logo, the app name and the site link.
 *
 * Why client-side: the card must look identical on the desktop dashboard
 * and inside the Android WebView without shipping font files or image
 * assets, and without a second rendering path to keep in sync. Canvas 2D
 * gives us both from one code path, and /api/report only has to answer
 * "what were the numbers".
 *
 * Six themes, two formats (feed 4:5 and story 9:16). The layout is a
 * vertical stack of fixed-height blocks whose gaps absorb the extra height,
 * so one drawing routine covers both ratios.
 */
(function () {
  "use strict";

  var SITE = "odu-tracker-site.vercel.app";
  var DISPLAY = '"Space Grotesk","Plus Jakarta Sans",-apple-system,"Segoe UI",Roboto,sans-serif';
  var UI = '"Plus Jakarta Sans",-apple-system,"Segoe UI",Roboto,sans-serif';
  var MONO = '"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace';

  /* ------------------------------------------------------------- themes
   * Each theme carries the whole palette so drawCard never reads a CSS
   * variable: the exported PNG must not change when the user flips the
   * dashboard to dark mode. */
  var THEMES = [
    { id: "midnight", name: "Midnight Gold",
      bg: ["#0a0d12", "#141c2a"],
      glows: [{ x: 0.12, y: -0.02, r: 0.85, c: "rgba(255,182,50,.16)" },
              { x: 0.95, y: 0.35, r: 0.70, c: "rgba(111,167,255,.10)" }],
      grid: "rgba(148,163,184,.055)", vignette: "rgba(0,0,0,.55)",
      panel: "rgba(255,255,255,.055)", hi: "rgba(255,255,255,.06)",
      stroke: "rgba(255,255,255,.10)", track: "rgba(255,255,255,.10)",
      text: "#eef3fa", muted: "#9db0c9", faint: "#71839c",
      acc: ["#ffd35e", "#ff9d2e"], bar: ["#ffb632", "#ff8f1f"],
      pill: "rgba(255,255,255,.08)" },
    { id: "daylight", name: "Daylight",
      bg: ["#f6f7fb", "#e8edf5"],
      glows: [{ x: 0.10, y: -0.04, r: 0.80, c: "rgba(255,182,50,.22)" },
              { x: 0.92, y: 0.30, r: 0.65, c: "rgba(47,111,228,.10)" }],
      grid: "rgba(19,28,43,.05)", vignette: "rgba(120,132,150,.18)",
      panel: "rgba(255,255,255,.80)", hi: "rgba(255,255,255,.65)",
      stroke: "rgba(19,28,43,.10)", track: "rgba(19,28,43,.10)",
      text: "#131c2b", muted: "#5a6b83", faint: "#8b9bb1",
      acc: ["#e08900", "#ffb632"], bar: ["#f0a51a", "#ffd05e"],
      pill: "rgba(19,28,43,.05)" },
    { id: "aurora", name: "Aurora",
      bg: ["#04120e", "#06231d"],
      glows: [{ x: 0.15, y: 0.00, r: 0.80, c: "rgba(53,240,176,.18)" },
              { x: 0.90, y: 0.50, r: 0.70, c: "rgba(63,214,142,.12)" }],
      grid: "rgba(148,233,201,.05)", vignette: "rgba(0,0,0,.50)",
      panel: "rgba(255,255,255,.05)", hi: "rgba(255,255,255,.06)",
      stroke: "rgba(148,233,201,.16)", track: "rgba(255,255,255,.10)",
      text: "#eafff8", muted: "#9fd9c6", faint: "#6fae9a",
      acc: ["#7cffd4", "#35e0a8"], bar: ["#35e0a8", "#7cffd4"],
      pill: "rgba(255,255,255,.08)" },
    { id: "ultraviolet", name: "Ultraviolet",
      bg: ["#0c061a", "#1a0e33"],
      glows: [{ x: 0.10, y: -0.02, r: 0.85, c: "rgba(160,107,255,.22)" },
              { x: 0.92, y: 0.45, r: 0.70, c: "rgba(255,107,214,.14)" }],
      grid: "rgba(196,181,253,.055)", vignette: "rgba(0,0,0,.55)",
      panel: "rgba(255,255,255,.06)", hi: "rgba(255,255,255,.07)",
      stroke: "rgba(255,255,255,.12)", track: "rgba(255,255,255,.10)",
      text: "#f4efff", muted: "#c3b6e8", faint: "#9386bd",
      acc: ["#d7b6ff", "#a06bff"], bar: ["#a06bff", "#ff6bd6"],
      pill: "rgba(255,255,255,.08)" },
    { id: "ember", name: "Ember",
      bg: ["#170705", "#2b1008"],
      glows: [{ x: 0.12, y: -0.02, r: 0.85, c: "rgba(255,122,60,.20)" },
              { x: 0.90, y: 0.40, r: 0.70, c: "rgba(255,201,60,.12)" }],
      grid: "rgba(255,190,150,.05)", vignette: "rgba(0,0,0,.50)",
      panel: "rgba(255,255,255,.055)", hi: "rgba(255,255,255,.06)",
      stroke: "rgba(255,255,255,.11)", track: "rgba(255,255,255,.10)",
      text: "#fff3ec", muted: "#e6bda6", faint: "#b98b74",
      acc: ["#ffc93c", "#ff7a3c"], bar: ["#ff7a3c", "#ffc93c"],
      pill: "rgba(255,255,255,.08)" },
    { id: "ink", name: "Ink",
      bg: ["#0b0b0c", "#17171a"],
      glows: [{ x: 0.50, y: -0.10, r: 0.90, c: "rgba(255,255,255,.07)" }],
      grid: "rgba(255,255,255,.045)", vignette: "rgba(0,0,0,.60)",
      panel: "rgba(255,255,255,.045)", hi: "rgba(255,255,255,.05)",
      stroke: "rgba(255,255,255,.13)", track: "rgba(255,255,255,.10)",
      text: "#f5f5f6", muted: "#a9a9ad", faint: "#77777c",
      acc: ["#ffffff", "#c9c9cf"], bar: ["#e8e8ea", "#8e8e96"],
      pill: "rgba(255,255,255,.07)" }
  ];

  var FORMATS = [
    { id: "feed", name: "Feed 4:5", w: 1080, h: 1350 },
    { id: "story", name: "Story 9:16", w: 1080, h: 1920 }
  ];

  /* what the card measures: rolling windows, the whole install, or the
     calendar month the card was born with. The backend maps each to a
     window and picks bar granularity from its span. */
  var RANGES = [
    { v: "24h", t: "24 h" },
    { v: "7d", t: "7 days" },
    { v: "21d", t: "3 weeks" },
    { v: "month", t: "This month" },
    { v: "install", t: "Since install" }
  ];

  var state = { theme: 0, format: 0, range: "month", data: null };
  try {
    var st = JSON.parse(localStorage.getItem("odu.report") || "{}");
    if (st.theme >= 0 && st.theme < THEMES.length) state.theme = st.theme;
    if (st.format >= 0 && st.format < FORMATS.length) state.format = st.format;
    if (st.range && RANGES.some(function (r) { return r.v === st.range; }))
      state.range = st.range;
  } catch (e) { /* private mode: defaults are fine */ }

  function saveState() {
    try {
      localStorage.setItem("odu.report",
        JSON.stringify({ theme: state.theme, format: state.format,
                         range: state.range }));
    } catch (e) { /* ignore */ }
  }

  /* ------------------------------------------------------------ helpers */
  function rr(ctx, x, y, w, h, r) {
    r = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }

  /* Arc through two points with a fixed radius - what the brand mark's two
   * swooshes are in the SVG. Canvas has no "arc through 2 points", so solve
   * for the centre: of the two candidates, the right one is the one where
   * p1 reaches p2 along a minor clockwise sweep (SVG's sweep-flag 1). */
  function arcThrough(x1, y1, x2, y2, r) {
    var mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
    var dx = x2 - x1, dy = y2 - y1;
    var d = Math.hypot(dx, dy) / 2;
    var h = Math.sqrt(Math.max(0, r * r - d * d));
    var ux = -dy / (2 * d), uy = dx / (2 * d);
    var cands = [{ x: mx + h * ux, y: my + h * uy },
                 { x: mx - h * ux, y: my - h * uy }];
    for (var i = 0; i < cands.length; i++) {
      var c = cands[i];
      var a1 = Math.atan2(y1 - c.y, x1 - c.x);
      var a2 = Math.atan2(y2 - c.y, x2 - c.x);
      var sweep = a2 - a1;
      while (sweep <= 0) sweep += Math.PI * 2;
      if (sweep <= Math.PI + 1e-6) return { c: c, a1: a1, a2: a1 + sweep, ccw: false };
    }
    var c0 = cands[0];
    return { c: c0, a1: Math.atan2(y1 - c0.y, x1 - c0.x),
             a2: Math.atan2(y2 - c0.y, x2 - c0.x), ccw: true };
  }

  /* The brand mark, drawn from the exact geometry of the site's #i-logo
   * symbol. Drawn rather than loaded as an image so the PNG never depends
   * on an SVG decode (and so canvas stays exportable everywhere). */
  function logo(ctx, x, y, size) {
    var k = size / 48;
    ctx.save();
    ctx.translate(x, y);
    ctx.scale(k, k);
    var g = ctx.createLinearGradient(0, 0, 48, 48);
    g.addColorStop(0, "#ffd35e");
    g.addColorStop(1, "#ff9d2e");
    rr(ctx, 0, 0, 48, 48, 11);
    ctx.fillStyle = g;
    ctx.fill();
    ctx.strokeStyle = "#221701";
    ctx.lineWidth = 3.6;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.beginPath();
    ctx.moveTo(16, 33);
    ctx.lineTo(16, 24);
    ctx.stroke();
    var a = arcThrough(16, 24, 24.5, 32.6, 7);
    ctx.beginPath();
    ctx.arc(a.c.x, a.c.y, 7, a.a1, a.a2, a.ccw);
    ctx.stroke();
    a = arcThrough(16, 24, 31.4, 39.1, 13);
    ctx.beginPath();
    ctx.arc(a.c.x, a.c.y, 13, a.a1, a.a2, a.ccw);
    ctx.stroke();
    ctx.beginPath();
    ctx.arc(16, 33, 3.1, 0, Math.PI * 2);
    ctx.fillStyle = "#221701";
    ctx.fill();
    ctx.restore();
  }

  function spacing(ctx, px) {
    try { ctx.letterSpacing = px + "px"; } catch (e) { /* older engines */ }
  }

  function label(ctx, str, x, y, o) {
    o = o || {};
    ctx.save();
    ctx.font = o.font || "";
    ctx.fillStyle = o.color || "#000";
    ctx.textAlign = o.align || "left";
    ctx.textBaseline = o.base || "alphabetic";
    spacing(ctx, o.track || 0);
    ctx.fillText(str, x, y);
    ctx.restore();
  }

  /* Shrink until it fits, then hard-truncate with an ellipsis: device
   * hostnames come straight from DHCP and can be arbitrarily long. */
  function fitFont(ctx, str, maxW, base, min, make) {
    var s = base;
    ctx.font = make(s);
    while (s > min && ctx.measureText(str).width > maxW) {
      s -= 2;
      ctx.font = make(s);
    }
    return s;
  }

  function clip(ctx, str, maxW) {
    str = String(str == null ? "" : str);
    if (ctx.measureText(str).width <= maxW) return str;
    var t = str;
    while (t.length > 1 && ctx.measureText(t + "...").width > maxW) t = t.slice(0, -1);
    return t + "...";
  }

  function num(v, dp) {
    if (v == null || isNaN(v)) return "n/a";
    var n = Number(v);
    if (dp == null) dp = Math.abs(n % 1) > 0.049 ? 1 : 0;
    return n.toFixed(dp);
  }

  function dayLabel(ts) {
    var d = new Date(ts * 1000);
    return d.getDate() + " " + ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][d.getMonth()];
  }

  function longDate(ts) {
    var d = new Date(ts * 1000);
    return d.getDate() + " " + ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][d.getMonth()] +
           " " + d.getFullYear();
  }

  /* ------------------------------------------------------------ drawing */
  function drawCard(cv, d, th, fmt) {
    var W = fmt.w, H = fmt.h;
    cv.width = W;
    cv.height = H;
    var ctx = cv.getContext("2d");
    var S = W / 1080;                 // every size below is authored at 1080
    var M = Math.round(72 * S);       // page margin
    var inner = W - 2 * M;
    var story = H / W >= 1.6;        // 9:16 story vs 4:5 feed (NOT H > W:
                                     // a 4:5 feed is taller than it is wide
                                     // too, and sizing it as a story pushed
                                     // the bars off their own panel)
    var padTop = Math.round(64 * S);
    var padBottom = Math.round(56 * S);
    var footerH = Math.round(58 * S);
    var gapMin = Math.round(26 * S);

    /* ---- background: base gradient, brand glows, faint grid, vignette */
    var bg = ctx.createLinearGradient(0, 0, 0, H);
    bg.addColorStop(0, th.bg[0]);
    bg.addColorStop(1, th.bg[1]);
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, W, H);

    th.glows.forEach(function (gl) {
      var cx = gl.x * W, cy = gl.y * H, r = gl.r * W;
      var rg = ctx.createRadialGradient(cx, cy, 0, cx, cy, r);
      rg.addColorStop(0, gl.c);
      rg.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = rg;
      ctx.fillRect(0, 0, W, H);
    });

    ctx.strokeStyle = th.grid;
    ctx.lineWidth = Math.max(1, 1 * S);
    var step = 72 * S;
    for (var gx = step; gx < W; gx += step) {
      ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, H); ctx.stroke();
    }
    for (var gy = step; gy < H; gy += step) {
      ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(W, gy); ctx.stroke();
    }

    var vg = ctx.createRadialGradient(W / 2, H * 0.42, Math.min(W, H) * 0.30,
                                      W / 2, H * 0.5, Math.max(W, H) * 0.78);
    vg.addColorStop(0, "rgba(0,0,0,0)");
    vg.addColorStop(1, th.vignette);
    ctx.fillStyle = vg;
    ctx.fillRect(0, 0, W, H);

    /* ---- block heights; gaps absorb the rest of the canvas, which is how
     * the same routine fills a 4:5 feed and a 9:16 story */
    var headH = Math.round(88 * S);
    var heroH = Math.round((story ? 300 : 250) * S);
    var chartH = Math.round((story ? 340 : 240) * S);
    var tileH = Math.round((story ? 186 : 160) * S);
    var tileGap = Math.round((story ? 20 : 18) * S);
    var statsH = tileH * 2 + tileGap;
    var stripH = Math.round((story ? 132 : 118) * S);

    var blocks = [headH, heroH, chartH, statsH, stripH];
    var used = blocks.reduce(function (a, b) { return a + b; }, 0);
    var footerTop = H - padBottom - footerH;
    var gap = (footerTop - padTop - used) / blocks.length;
    if (gap < gapMin) {                     // never let blocks collide
      chartH = Math.max(Math.round(150 * S), chartH - (gapMin - gap) * blocks.length);
      gap = gapMin;
    } else if (gap > Math.round(96 * S)) {   // story: give the surplus to the chart
      var extra = gap - Math.round(96 * S);
      chartH += extra * (blocks.length - 1);
      gap = Math.round(96 * S);
    }
    blocks[2] = chartH;    // keep the stack in step with any adjustment above

    var ys = [], y = padTop;
    for (var i = 0; i < blocks.length; i++) {
      ys.push(y);
      y += blocks[i] + gap;
    }

    /* ---- shared panel look: soft fill, hairline, top highlight */
    function panel(x, py, w, h, r) {
      rr(ctx, x, py, w, h, r == null ? 26 * S : r);
      ctx.fillStyle = th.panel;
      ctx.fill();
      ctx.save();
      ctx.clip();
      var hg = ctx.createLinearGradient(0, py, 0, py + h * 0.55);
      hg.addColorStop(0, th.hi);
      hg.addColorStop(1, "rgba(255,255,255,0)");
      ctx.fillStyle = hg;
      ctx.fillRect(x, py, w, h * 0.55);
      ctx.restore();
      rr(ctx, x, py, w, h, r == null ? 26 * S : r);
      ctx.strokeStyle = th.stroke;
      ctx.lineWidth = Math.max(1, 1.4 * S);
      ctx.stroke();
    }

    /* ---- header: logo, app name, report label, period pill */
    (function header(hy) {
      var ls = headH;
      logo(ctx, M, hy, ls);
      var tx = M + ls + 24 * S;
      label(ctx, "ODU TRACKER", tx, hy + 38 * S, {
        font: "700 " + Math.round(34 * S) + "px " + DISPLAY,
        color: th.text, track: 2.5 * S });
      label(ctx, (d.range === "month" || !d.range) ? "MONTHLY REPORT"
                                                  : "USAGE REPORT",
            tx, hy + 70 * S, {
        font: "600 " + Math.round(19 * S) + "px " + MONO,
        color: th.muted, track: 4.5 * S });

      var pillTxt = d.short || "";
      spacing(ctx, 1.5 * S);              // measure with the tracking it
      ctx.font = "700 " + Math.round(22 * S) + "px " + MONO;   // is drawn with
      var pw = ctx.measureText(pillTxt).width + 44 * S;
      spacing(ctx, 0);
      var ph = 52 * S, px = W - M - pw, py = hy + (headH - ph) / 2;
      rr(ctx, px, py, pw, ph, ph / 2);
      ctx.fillStyle = th.pill;
      ctx.fill();
      ctx.strokeStyle = th.stroke;
      ctx.lineWidth = Math.max(1, 1.4 * S);
      ctx.stroke();
      label(ctx, pillTxt, px + pw / 2, py + ph / 2 + 8 * S, {
        font: "700 " + Math.round(22 * S) + "px " + MONO,
        color: th.acc[0], align: "center", track: 1.5 * S });
    })(ys[0]);

    /* ---- hero: the period's data as one number, against the plan */
    (function hero(hy) {
      panel(M, hy, inner, heroH);
      var pad = 40 * S;
      var x = M + pad, w = inner - 2 * pad;
      var u = d.usage || {};
      /* the router's own counter when it applies (current month), else
         what the app tracked - the sub line spells out the difference */
      var heroGb = u.router_gb != null ? u.router_gb : u.used_gb;
      var rolling = d.range && d.range !== "month";

      label(ctx, rolling ? "DATA USED · " + String(d.label || "").toUpperCase()
                         : "DATA USED THIS MONTH",
            x, hy + 56 * S, {
        font: "800 " + Math.round(21 * S) + "px " + UI,
        color: th.muted, track: 3.2 * S });

      if (u.pct != null) {
        label(ctx, num(u.pct, 0) + "%", x + w, hy + 62 * S, {
          font: "700 " + Math.round(40 * S) + "px " + DISPLAY,
          color: th.acc[0], align: "right" });
      }

      var big = num(heroGb, 1);
      var bigSize = Math.round((story ? 132 : 112) * S);
      ctx.font = "700 " + bigSize + "px " + DISPLAY;
      var bw = ctx.measureText(big).width;
      var baseY = hy + heroH * 0.64;
      label(ctx, big, x, baseY, { font: "700 " + bigSize + "px " + DISPLAY,
                                  color: th.text });
      label(ctx, "GB", x + bw + 16 * S, baseY - 4 * S, {
        font: "600 " + Math.round(42 * S) + "px " + DISPLAY, color: th.muted });

      /* quota bar: drawn only when a plan is known. An empty track with
         no plan behind it reads as "0% used", which would be a lie. */
      var pct = u.pct == null ? 0 : Math.max(0, Math.min(100, u.pct));
      if (u.pct != null) {
        var barY = hy + heroH - 70 * S, barH = 16 * S;
        rr(ctx, x, barY, w, barH, barH / 2);
        ctx.fillStyle = th.track;
        ctx.fill();
        if (pct > 0) {
          var fillW = Math.max(barH, w * pct / 100);
          var fg = ctx.createLinearGradient(x, 0, x + fillW, 0);
          fg.addColorStop(0, th.acc[1]);
          fg.addColorStop(1, th.acc[0]);
          ctx.save();
          ctx.shadowColor = th.acc[0];
          ctx.shadowBlur = 22 * S;
          rr(ctx, x, barY, fillW, barH, barH / 2);
          ctx.fillStyle = fg;
          ctx.fill();
          ctx.restore();
        }
      }

      /* sub line: plan + the tracked number when the router's counter is
         the hero, + projection, or the honest "not enough yet" */
      var bits = [];
      if (u.plan_gb) bits.push(num(u.plan_gb, 0) + " GB plan");
      if (u.router_gb != null && u.router_gb > (u.used_gb || 0))
        bits.push(num(u.used_gb, 1) + " GB tracked since install");
      if (u.forecast_gb && u.forecast_gb > (u.used_gb || 0))
        bits.push("on pace for " + num(u.forecast_gb, 0) + " GB");
      if (u.peak) bits.push("peak " + num(u.peak.gb, 1) + " GB on " + dayLabel(u.peak.ts));
      if (bits.length > 3) bits.length = 3;      // one line, never wraps
      if (!bits.length) bits.push((d.days_tracked || 0) + " days of samples so far");
      label(ctx, bits.join("   ·   "), x, hy + heroH - 26 * S, {
        font: "500 " + Math.round(23 * S) + "px " + UI, color: th.faint });
    })(ys[1]);

    /* ---- daily usage bars */
    (function chart(cy) {
      panel(M, cy, inner, chartH);
      var pad = 34 * S;
      var x = M + pad, w = inner - 2 * pad;
      var u = d.usage || {};
      var series = u.series || [];
      var bucket = d.bucket || "day";   // declared first: the title reads it

      label(ctx, bucket === "hour" ? "HOURLY USAGE"
            : bucket === "week" ? "WEEKLY USAGE" : "DAILY USAGE",
            x, cy + 54 * S, {
        font: "800 " + Math.round(21 * S) + "px " + UI,
        color: th.muted, track: 3.2 * S });
      if (u.peak) {
        label(ctx, "peak " + num(u.peak.gb, 1) + " GB · " + dayLabel(u.peak.ts),
              x + w, cy + 54 * S, {
                font: "600 " + Math.round(19 * S) + "px " + MONO,
                color: th.faint, align: "right" });
      }

      var labelRow = 40 * S;                       // reserved under the bars
      var top = cy + 68 * S;
      var bottom = cy + chartH - pad - labelRow;
      var areaH = bottom - top;
      if (areaH < 30 * S) return;

      var bars = d.bar_count || d.days_in_month || 31;
      var stepS = bucket === "hour" ? 3600 : bucket === "week" ? 7 * 86400 : 86400;
      var win0 = d.window_start || 0;
      var idxOf = win0
        ? function (ts) { return Math.round((ts - win0) / stepS); }
        : function (ts) { return new Date(ts * 1000).getDate() - 1; };
      var vals = [];
      for (var i = 0; i < bars; i++) vals.push(0);
      series.forEach(function (s) {
        var i = idxOf(s.ts);
        if (i >= 0 && i < bars) vals[i] += s.delta;
      });
      var max = Math.max.apply(null, vals.concat([0.0001]));
      var slot = w / bars;
      var bw = Math.max(5 * S, Math.min(40 * S, slot * 0.62));
      var peakIdx = u.peak ? idxOf(u.peak.ts) : -1;

      vals.forEach(function (v, idx) {
        var bx = x + slot * idx + (slot - bw) / 2;
        var h = v > 0 ? Math.max(6 * S, areaH * v / max) : 0;
        if (!h) {
          if (v === 0) { /* keep the empty day as a faint stub on the floor */
            ctx.fillStyle = th.track;
            rr(ctx, bx, bottom - 4 * S, bw, 4 * S, 2 * S);
            ctx.fill();
          }
          return;
        }
        var by = bottom - h;
        var g = ctx.createLinearGradient(0, by, 0, bottom);
        var hot = idx === peakIdx;
        g.addColorStop(0, hot ? th.acc[0] : th.bar[0]);
        g.addColorStop(1, hot ? th.acc[1] : th.bar[1]);
        ctx.save();
        if (hot) { ctx.shadowColor = th.acc[0]; ctx.shadowBlur = 16 * S; }
        rr(ctx, bx, by, bw, h, Math.min(bw / 2, 8 * S));
        ctx.fillStyle = g;
        ctx.fill();
        ctx.restore();
      });

      ctx.strokeStyle = th.stroke;
      ctx.lineWidth = Math.max(1, 1.4 * S);
      ctx.beginPath();
      ctx.moveTo(x, bottom + 1 * S);
      ctx.lineTo(x + w, bottom + 1 * S);
      ctx.stroke();

      var ticks = [1, Math.round(bars / 2), bars];
      ticks.forEach(function (t, i) {
        if (t < 1 || t > bars) return;
        var tx = x + slot * (t - 0.5);
        var txt;
        if (d.range === "month" || !d.range) {
          txt = String(t);                       // day of the month
        } else {
          var tts = win0 + (t - 1) * stepS;
          if (bucket === "hour") {
            var hh = new Date(tts * 1000).getHours();
            txt = (hh < 10 ? "0" : "") + hh + ":00";
          } else {
            txt = dayLabel(tts);
          }
        }
        label(ctx, txt, tx, cy + chartH - pad, {
          font: "600 " + Math.round(18 * S) + "px " + MONO,
          color: th.faint,
          align: i === 0 ? "left" : (i === 2 ? "right" : "center") });
      });

      if (!series.length) {
        label(ctx, "no usage samples yet - the poller fills this in",
              x + w / 2, top + areaH / 2, {
                font: "500 " + Math.round(22 * S) + "px " + UI,
                color: th.faint, align: "center" });
      }
    })(ys[2]);

    /* ---- four stat tiles */
    (function stats(sy) {
      var gapX = tileGap;
      var tw = (inner - gapX) / 2;
      var dev = d.devices || {}, spd = d.speed, vou = d.vouchers || {};
      var tiles = [
        { k: "DEVICES SEEN", v: num(dev.seen, 0),
          s: dev.new ? dev.new + (d.range === "month" || !d.range
                                  ? " new this month"
                                  : d.range === "install"
                                    ? " new since install"
                                    : " new in this period")
                     : "no new devices" },
        { k: "AVG DOWNLOAD", v: spd ? num(spd.down, 1) : "n/a",
          s: spd ? "Mbps · " + spd.ping + " ms ping · " + spd.tests + " tests"
                 : "no speed tests yet" },
        { k: "VOUCHERS", v: num(vou.issued, 0),
          s: vou.claimed ? vou.claimed + " claimed" : "guest codes issued" },
        { k: "ALERTS", v: num(d.alerts, 0), s: "worth knowing" }
      ];
      tiles.forEach(function (t, i) {
        var col = i % 2, row = Math.floor(i / 2);
        var tx = M + col * (tw + gapX);
        var ty = sy + row * (tileH + tileGap);
        panel(tx, ty, tw, tileH, 24 * S);
        var pad = 30 * S;
        var ix = tx + pad, iw = tw - 2 * pad;
        label(ctx, t.k, ix, ty + 49 * S, {
          font: "800 " + Math.round(19 * S) + "px " + UI,
          color: th.muted, track: 2.6 * S });
        var vs = fitFont(ctx, t.v, iw, Math.round((story ? 58 : 52) * S),
                         Math.round(30 * S),
                         function (px) { return "700 " + px + "px " + DISPLAY; });
        label(ctx, t.v, ix, ty + (story ? 117 : 107) * S,
              { font: "700 " + vs + "px " + DISPLAY, color: th.text });
        ctx.font = "500 " + Math.round(22 * S) + "px " + UI;
        label(ctx, clip(ctx, t.s, iw), ix, ty + (story ? 155 : 141) * S,
              { font: "500 " + Math.round(22 * S) + "px " + UI, color: th.faint });
      });
    })(ys[3]);

    /* ---- top device / top domain strip */
    (function strip(y0) {
      panel(M, y0, inner, stripH);
      var pad = 30 * S;
      var half = (inner - 2 * pad) / 2;
      var td = d.top_device, dm = d.top_domain;

      function side(x, w, key, val, sub, valColor) {
        label(ctx, key, x, y0 + 46 * S, {
          font: "800 " + Math.round(19 * S) + "px " + UI,
          color: th.muted, track: 2.6 * S });
        if (sub) {
          label(ctx, sub, x + w, y0 + 46 * S, {
            font: "600 " + Math.round(19 * S) + "px " + MONO,
            color: th.faint, align: "right" });
        }
        var vs = fitFont(ctx, val, w, Math.round((story ? 40 : 36) * S),
                         Math.round(24 * S),
                         function (px) { return "700 " + px + "px " + DISPLAY; });
        label(ctx, val, x, y0 + (story ? 104 : 96) * S,
              { font: "700 " + vs + "px " + DISPLAY, color: valColor || th.text });
      }

      side(M + pad, half, "TOP DEVICE",
           td ? (td.hostname || td.mac) : "no DNS log yet",
           td ? td.hits + " lookups" + (td.share ? " · " + Math.round(td.share * 100) + "%" : "")
              : "enable website logging");
      var rx = M + pad + half + pad;
      ctx.strokeStyle = th.stroke;
      ctx.lineWidth = Math.max(1, 1.4 * S);
      ctx.beginPath();
      ctx.moveTo(M + pad + half + pad / 2, y0 + 30 * S);
      ctx.lineTo(M + pad + half + pad / 2, y0 + stripH - 30 * S);
      ctx.stroke();
      side(rx, half, "TOP DOMAIN",
           dm ? dm.domain : "no DNS log yet",
           dm ? dm.hits + " lookups" : "enable website logging",
           th.acc[0]);
    })(ys[4]);

    /* ---- footer: logo, app name, generated date, site link */
    (function footer() {
      ctx.strokeStyle = th.stroke;
      ctx.lineWidth = Math.max(1, 1.4 * S);
      ctx.beginPath();
      ctx.moveTo(M, footerTop - 14 * S);
      ctx.lineTo(W - M, footerTop - 14 * S);
      ctx.stroke();

      var fs = 40 * S;
      logo(ctx, M, footerTop + 4 * S, fs);
      var tx = M + fs + 16 * S;
      ctx.font = "700 " + Math.round(24 * S) + "px " + DISPLAY;
      var name = "ODU TRACKER";
      ctx.fillStyle = th.text;
      spacing(ctx, 1.5 * S);
      ctx.fillText(name, tx, footerTop + 32 * S);
      var nx = tx + ctx.measureText(name).width;
      spacing(ctx, 0);
      label(ctx, "  ·  generated " + longDate(d.generated_at || Date.now() / 1000),
            nx, footerTop + 32 * S, {
              font: "500 " + Math.round(20 * S) + "px " + UI, color: th.faint });

      label(ctx, SITE, W - M, footerTop + 32 * S, {
        font: "600 " + Math.round(24 * S) + "px " + MONO,
        color: th.acc[0], align: "right" });
    })();
  }

  /* ------------------------------------------------------------- fonts
   * The dashboard loads Space Grotesk / Plus Jakarta / JetBrains over the
   * network; the Android page ships no web fonts at all. Wait for what is
   * there, fall back to the system stack for whatever is not - never block
   * the render on a font that may never arrive. */
  function ensureFonts() {
    if (!document.fonts || !document.fonts.load) return Promise.resolve();
    var want = ['700 100px "Space Grotesk"', '800 40px "Plus Jakarta Sans"',
                '600 40px "JetBrains Mono"'];
    return Promise.all(want.map(function (f) {
      try { return document.fonts.load(f).catch(function () { return null; }); }
      catch (e) { return Promise.resolve(null); }
    })).then(function () {
      try { return document.fonts.ready; } catch (e) { return null; }
    });
  }

  /* --------------------------------------------------------------- UI */
  var CSS = [
    ".rc-back{position:fixed;inset:0;z-index:90;background:rgba(4,7,12,.72);",
    "  backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);",
    "  display:flex;align-items:center;justify-content:center;padding:18px;",
    "  animation:rcFade .16s ease}",
    "@keyframes rcFade{from{opacity:0}to{opacity:1}}",
    ".rc-box{width:min(540px,100%);max-height:94vh;overflow:auto;background:var(--panel,#101620);",
    "  border:1px solid var(--line,#202b3b);border-radius:20px;",
    "  box-shadow:0 30px 90px rgba(0,0,0,.55);padding:18px 18px 16px;",
    "  font-family:var(--font,system-ui,sans-serif);color:var(--text,#eef3fa)}",
    ".rc-hd{display:flex;align-items:center;gap:10px;margin-bottom:14px}",
    ".rc-hd h3{margin:0;font-family:var(--font-d,var(--font));font-size:1.05rem;",
    "  font-weight:700;letter-spacing:.4px;flex:1}",
    ".rc-x{background:none;border:1px solid var(--line,#202b3b);color:var(--muted,#9ca9bd);",
    "  width:30px;height:30px;border-radius:9px;cursor:pointer;font-size:15px;line-height:1}",
    ".rc-x:hover{background:var(--panel3,#1b2533);color:var(--text,#eef3fa)}",
    ".rc-row{display:flex;align-items:center;gap:10px;margin-bottom:12px;flex-wrap:wrap}",
    ".rc-cap{font-size:.68rem;font-weight:800;letter-spacing:.14em;text-transform:uppercase;",
    "  color:var(--faint,#64748f);min-width:62px}",
    ".rc-sw{width:34px;height:34px;border-radius:50%;border:2px solid transparent;",
    "  cursor:pointer;padding:0;position:relative;box-shadow:inset 0 0 0 1px rgba(255,255,255,.18)}",
    ".rc-sw[aria-pressed=true]{border-color:var(--accent,#ffb632);",
    "  transform:scale(1.08)}",
    ".rc-sw:focus-visible{outline:2px solid var(--accent,#ffb632);outline-offset:2px}",
    ".rc-seg{display:flex;flex-wrap:wrap;gap:6px;background:var(--panel2,#151d29);padding:4px;border-radius:11px;",
    "  border:1px solid var(--line,#202b3b)}",
    ".rc-seg button{background:none;border:none;color:var(--muted,#9ca9bd);font:inherit;",
    "  font-size:.74rem;font-weight:700;padding:7px 11px;border-radius:8px;cursor:pointer}",
    ".rc-seg button[aria-pressed=true]{background:var(--accent,#ffb632);color:#221a02}",
    ".rc-prev{--ar:.8;width:min(100%,calc(48vh * var(--ar)));margin:0 auto 12px;",
    "  position:relative;line-height:0}",
    ".rc-prev canvas{width:100%;height:auto;display:block;border-radius:12px;",
    "  border:1px solid var(--line,#202b3b)}",
    ".rc-load{position:absolute;inset:0;display:grid;place-items:center;background:var(--panel2,#151d29);",
    "  border-radius:12px;color:var(--muted,#9ca9bd);font-size:.8rem;line-height:1.5}",
    ".rc-acts{display:flex;gap:9px;align-items:center}",
    ".rc-acts .rc-go{flex:1;background:linear-gradient(135deg,var(--accent2,#ffce57),var(--accent,#ffb632));",
    "  color:#221a02;border:none;font:inherit;font-weight:800;font-size:.82rem;",
    "  padding:11px 14px;border-radius:11px;cursor:pointer;letter-spacing:.03em}",
    ".rc-acts .rc-go:disabled{opacity:.6;cursor:default}",
    ".rc-acts .rc-alt{background:none;border:1px solid var(--line,#202b3b);color:var(--muted,#9ca9bd);",
    "  font:inherit;font-weight:700;font-size:.82rem;padding:11px 14px;border-radius:11px;cursor:pointer}",
    ".rc-hint{font-size:.72rem;color:var(--faint,#64748f);margin:10px 2px 0;line-height:1.5}",
    /* the phone page is neo-brutalist: hard borders and offset shadows, so
       the sheet reads as part of that UI instead of a foreign overlay */
    ".rc-box.rc-mob{background:var(--panel,#fff);border:1.5px solid var(--ink,#0a0a0a);",
    "  border-radius:16px;box-shadow:5px 5px 0 var(--ink,#0a0a0a);color:var(--ink,#0a0a0a)}",
    ".rc-box.rc-mob .rc-x{border:1.5px solid var(--ink,#0a0a0a);color:var(--ink,#0a0a0a);border-radius:10px}",
    ".rc-box.rc-mob .rc-cap{color:var(--faint,#8b867c)}",
    ".rc-box.rc-mob .rc-seg{background:var(--panel2,#fbfaf5);border:1.5px solid var(--ink,#0a0a0a)}",
    ".rc-box.rc-mob .rc-seg button{color:var(--mut,#5f5b52)}",
    ".rc-box.rc-mob .rc-seg button[aria-pressed=true]{background:var(--acc,#ffb632);color:#0a0a0a}",
    ".rc-box.rc-mob .rc-sw[aria-pressed=true]{border-color:var(--ink,#0a0a0a)}",
    ".rc-box.rc-mob .rc-acts .rc-alt{border:1.5px solid var(--ink,#0a0a0a);color:var(--ink,#0a0a0a);border-radius:12px}",
    ".rc-box.rc-mob .rc-prev canvas{border:1.5px solid var(--ink,#0a0a0a)}",
    ".rc-box.rc-mob .rc-load{background:var(--panel2,#fbfaf5)}",
    "@media (max-width:420px){.rc-cap{min-width:100%}.rc-row{gap:8px}}"
  ].join("");

  var ui = null;

  function ensureStyle() {
    if (document.getElementById("rc-style")) return;
    var s = document.createElement("style");
    s.id = "rc-style";
    s.textContent = CSS;
    document.head.appendChild(s);
  }

  function buildUI() {
    ensureStyle();
    var mob = !!document.querySelector("nav button[data-v]");
    var back = document.createElement("div");
    back.className = "rc-back";
    back.hidden = true;
    back.innerHTML =
      '<div class="rc-box' + (mob ? " rc-mob" : "") + '" role="dialog" aria-modal="true" ' +
      'aria-label="Report card">' +
        '<div class="rc-hd"><h3>Report card</h3>' +
          '<button class="rc-x" type="button" aria-label="Close">✕</button></div>' +
        '<div class="rc-row"><span class="rc-cap">Theme</span>' +
          '<span class="rc-themes"></span></div>' +
        '<div class="rc-row"><span class="rc-cap">Size</span>' +
          '<span class="rc-seg rc-formats"></span></div>' +
        '<div class="rc-row"><span class="rc-cap">Range</span>' +
          '<span class="rc-seg rc-ranges"></span></div>' +
        '<div class="rc-prev"><canvas width="1080" height="1350"></canvas>' +
          '<div class="rc-load">crunching the numbers…</div></div>' +
        '<div class="rc-acts">' +
          '<button class="rc-go" type="button">DOWNLOAD PNG</button>' +
          '<button class="rc-alt rc-share" type="button" hidden>SHARE</button>' +
        '</div>' +
        '<p class="rc-hint"></p>' +
      '</div>';
    document.body.appendChild(back);

    var themes = back.querySelector(".rc-themes");
    THEMES.forEach(function (t, i) {
      var b = document.createElement("button");
      b.type = "button";
      b.className = "rc-sw";
      b.title = t.name;
      b.setAttribute("aria-label", "Theme: " + t.name);
      b.style.background = "linear-gradient(135deg," + t.bg[1] + "," + t.bg[0] + ")";
      b.onclick = function () { state.theme = i; saveState(); render(); };
      themes.appendChild(b);
    });

    var seg = back.querySelector(".rc-formats");
    FORMATS.forEach(function (f, i) {
      var b = document.createElement("button");
      b.type = "button";
      b.textContent = f.name;
      b.onclick = function () { state.format = i; saveState(); render(); };
      seg.appendChild(b);
    });

    var rseg = back.querySelector(".rc-ranges");
    RANGES.forEach(function (rg) {
      var b = document.createElement("button");
      b.type = "button";
      b.textContent = rg.t;
      b.onclick = function () {
        if (state.range === rg.v) return;
        state.range = rg.v;
        saveState();
        reload();               // a new range is new numbers, not a redraw
      };
      rseg.appendChild(b);
    });

    back.querySelector(".rc-x").onclick = close;
    back.addEventListener("click", function (e) { if (e.target === back) close(); });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && !back.hidden) close();
    });
    back.querySelector(".rc-go").onclick = download;
    var shareBtn = back.querySelector(".rc-share");
    if (navigator.share) {
      shareBtn.hidden = false;
      shareBtn.onclick = share;
    }

    ui = {
      back: back,
      canvas: back.querySelector("canvas"),
      load: back.querySelector(".rc-load"),
      hint: back.querySelector(".rc-hint"),
      go: back.querySelector(".rc-go"),
      themeBtns: Array.prototype.slice.call(back.querySelectorAll(".rc-sw")),
      fmtBtns: Array.prototype.slice.call(back.querySelectorAll(".rc-formats button")),
      rangeBtns: Array.prototype.slice.call(back.querySelectorAll(".rc-ranges button"))
    };
    return ui;
  }

  function syncControls() {
    ui.themeBtns.forEach(function (b, i) {
      b.setAttribute("aria-pressed", i === state.theme ? "true" : "false");
    });
    ui.fmtBtns.forEach(function (b, i) {
      b.setAttribute("aria-pressed", i === state.format ? "true" : "false");
    });
    ui.rangeBtns.forEach(function (b, i) {
      b.setAttribute("aria-pressed",
        RANGES[i].v === state.range ? "true" : "false");
    });
    var fmt = FORMATS[state.format];
    ui.back.querySelector(".rc-prev").style.setProperty("--ar", fmt.w / fmt.h);
  }

  function loadData() {
    var q = state.range === "month" ? ""
          : "?range=" + encodeURIComponent(state.range);
    return fetch("/api/report" + q).then(function (r) {
      if (!r.ok) throw new Error("http " + r.status);
      return r.json();
    }).then(function (d) {
      state.data = d;
      return d;
    });
  }

  /* range changed: drop the old numbers, fetch the new window, redraw */
  function reload() {
    if (!ui) return;
    state.data = null;
    ui.load.hidden = false;
    ui.load.textContent = "crunching the numbers…";
    loadData().then(render).catch(function () {
      if (!ui) return;
      ui.load.hidden = false;
      ui.load.textContent = "could not load the numbers - try again";
    });
  }

  function render() {
    if (!ui) return;
    syncControls();
    var d = state.data;
    if (!d) { ui.load.hidden = false; return; }
    ui.load.hidden = true;
    var fmt = FORMATS[state.format];
    ui.go.disabled = true;
    ensureFonts().then(function () {
      drawCard(ui.canvas, d, THEMES[state.theme], fmt);
      ui.go.disabled = false;
      ui.hint.textContent = d.has_data === false
        ? "Not enough data yet - the card fills in as the poller samples your traffic."
        : "PNG is " + fmt.w + "×" + fmt.h + ". " +
          (touchLike() ? "Press and hold the image to save it, or use Share."
                       : "Ready to post - it carries the app name and site link.");
    }).catch(function () {
      ui.go.disabled = false;
      ui.load.hidden = false;
      ui.load.textContent = "could not render the card - try again";
    });
  }

  function touchLike() {
    return ("ontouchstart" in window) || (navigator.maxTouchPoints || 0) > 0;
  }

  function fileName(d) {
    return "odu-tracker-" + (d.period || "report") + "-" +
           THEMES[state.theme].id + ".png";
  }

  function withBlob(fn) {
    var d = state.data || {};
    if (!ui.canvas.toBlob) return;
    ui.canvas.toBlob(function (blob) {
      if (!blob) return;
      fn(blob, d);
    }, "image/png");
  }

  function download() {
    withBlob(function (blob, d) {
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = fileName(d);
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
    });
  }

  function share() {
    withBlob(function (blob, d) {
      var file;
      try {
        file = new File([blob], fileName(d), { type: "image/png" });
      } catch (e) { download(); return; }
      if (!navigator.canShare || !navigator.canShare({ files: [file] })) {
        download();
        return;
      }
      var u = d.usage || {};
      var heroGb = u.router_gb != null ? u.router_gb : u.used_gb;
      navigator.share({
        files: [file],
        title: d.range === "month" || !d.range ? "My ODU Tracker month"
                                               : "My ODU Tracker report",
        text: (d.label || "") + ": " + num(heroGb, 1) + " GB used on " + SITE
      }).catch(function () { /* user cancelled: nothing to do */ });
    });
  }

  function open() {
    ensureStyle();
    if (!ui) buildUI();
    ui.back.hidden = false;
    document.body.style.overflow = "hidden";
    syncControls();
    ui.load.hidden = false;
    ui.load.textContent = "crunching the numbers…";
    loadData().then(render).catch(function () {
      ui.load.hidden = false;
      ui.load.textContent = state.data
        ? "offline - showing the last numbers I fetched"
        : "could not load the report - check you are signed in";
      if (state.data) render();
    });
  }

  function close() {
    if (!ui) return;
    ui.back.hidden = true;
    document.body.style.overflow = "";
  }

  /* one entry point, on both dashboards: a #btnReport anywhere */
  document.addEventListener("click", function (e) {
    var t = e.target;
    if (t && t.closest && t.closest("#btnReport")) {
      e.preventDefault();
      open();
    }
  });

  window.ReportCard = { open: open, close: close,
                        draw: drawCard, themes: THEMES, formats: FORMATS };
})();
