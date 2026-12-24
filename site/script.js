/* ============================================================
   ODU TRACKER landing, theme toggle, release data, reveal, boost
   ============================================================ */
'use strict';

const REPO = 'Ademileke12/odu-tracker';
const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;

/* ------------------------------------------------ light / dark toggle */
const modeBtn = document.getElementById('modeBtn');
const modeIco = document.getElementById('modeIco');

function applyMode(dark) {
  document.body.classList.toggle('dark', dark);
  if (modeIco) modeIco.textContent = dark ? '☀' : '☾';
  try { localStorage.setItem('odu-mode', dark ? 'dark' : 'light'); } catch { /* private mode */ }
}

let storedDark = false;
try { storedDark = localStorage.getItem('odu-mode') === 'dark'; } catch { /* ignore */ }
// ?theme=dark / ?theme=light previews a theme without touching the toggle
try {
  const q = new URLSearchParams(location.search).get('theme');
  if (q) storedDark = q === 'dark';
} catch { /* ignore */ }
applyMode(storedDark);

modeBtn?.addEventListener('click', () => {
  applyMode(!document.body.classList.contains('dark'));
});

/* ------------------------------------------------ mobile nav menu */
const navBtn = document.getElementById('navBtn');
const topnav = document.getElementById('topnav');
navBtn?.addEventListener('click', () => {
  const open = !!topnav?.classList.toggle('open');
  navBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
});
topnav?.addEventListener('click', (e) => {
  if (e.target.closest('a')) {
    topnav.classList.remove('open');
    navBtn?.setAttribute('aria-expanded', 'false');
  }
});

/* ------------------------------------------------ light ads
   Paste your Google AdSense publisher id below (Vercel settings can also
   hold it, but this is the one switch). Empty string = the slot on the
   page stays hidden and ZERO ad code is ever loaded.
   1. AD_CLIENT: your id from AdSense, like "ca-pub-1234567890123456"
   2. optionally AD_SLOT: the id of one responsive display unit you create
      in AdSense. If you leave it empty, only the page-wide "Auto ads"
      toggle in AdSense will place anything.
   3. name site/ads.txt.example to ads.txt with your id, see that file.   */
const AD_CLIENT = '';
const AD_SLOT = '';
(function ads() {
  const slot = document.getElementById('adSlot');
  if (!slot || !AD_CLIENT) return;
  const s = document.createElement('script');
  s.async = true;
  s.crossOrigin = 'anonymous';
  s.src = 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client='
    + encodeURIComponent(AD_CLIENT);
  document.head.appendChild(s);
  if (!AD_SLOT) return;                     // auto ads only
  slot.classList.add('on');
  slot.setAttribute('aria-hidden', 'false');
  const ins = document.createElement('ins');
  ins.className = 'adsbygoogle';
  ins.style.display = 'block';
  ins.setAttribute('data-ad-client', AD_CLIENT);
  ins.setAttribute('data-ad-slot', AD_SLOT);
  ins.setAttribute('data-ad-format', 'auto');
  ins.setAttribute('data-full-width-responsive', 'true');
  slot.appendChild(ins);
  try { (window.adsbygoogle = window.adsbygoogle || []).push({}); } catch { /* retry noop */ }
})();

/* ------------------------------------------------ release announcement
   Dismissal is stored PER RELEASE (keyed on data-rel), when v1.4.0
   ships the strip comes back on its own. */
const newsbar = document.getElementById('newsbar');
if (newsbar) {
  const rel = newsbar.dataset.rel || 'v1';
  let gone = '';
  try { gone = localStorage.getItem('odu-news-dismissed') || ''; } catch { /* ignore */ }
  if (gone === rel) newsbar.hidden = true;
  document.getElementById('newsbarX')?.addEventListener('click', () => {
    newsbar.hidden = true;
    try { localStorage.setItem('odu-news-dismissed', rel); } catch { /* private mode */ }
  });
}

/* ------------------------------------------------ reveal on scroll */
const io = new IntersectionObserver((entries) => {
  for (const e of entries) {
    if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
  }
}, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });
document.querySelectorAll('.reveal').forEach((el) => io.observe(el));

/* ------------------------------------------------ feature deck (hero) */
(function deck() {
  const root = document.getElementById('slides');
  if (!root) return;
  const slides = [...root.querySelectorAll('.slide')];
  const dots = [...document.querySelectorAll('#deckDots button')];
  const count = document.getElementById('deckCount');
  const nav = document.querySelector('.deck-nav');
  const copy = document.querySelector('.hero-copy');
  const pad = (n) => String(n).padStart(2, '0');
  let i = 0;
  let timer = null;

  function show(n, manual) {
    i = (n + slides.length) % slides.length;
    slides.forEach((s, k) => s.classList.toggle('on', k === i));
    dots.forEach((d, k) => d.classList.toggle('on', k === i));
    if (count) count.textContent = pad(i + 1) + ' / ' + pad(slides.length);
    if (manual) restart();
  }

  function restart() {
    if (timer) clearInterval(timer);
    if (reduceMotion) return;          // no autoplay for reduced-motion users
    timer = setInterval(() => show(i + 1), 6000);
  }

  nav?.addEventListener('click', (e) => {
    const arrow = e.target.closest('.deck-arrow');
    if (arrow) { show(i + (+arrow.dataset.dir), true); return; }
    const dot = e.target.closest('[data-go]');
    if (dot) show(+dot.dataset.go, true);
  });
  // pause while the reader is hovering or tabbing through the deck
  copy?.addEventListener('mouseenter', () => timer && clearInterval(timer));
  copy?.addEventListener('mouseleave', restart);
  copy?.addEventListener('focusin', () => timer && clearInterval(timer));
  copy?.addEventListener('focusout', restart);
  nav?.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft') { show(i - 1, true); e.preventDefault(); }
    if (e.key === 'ArrowRight') { show(i + 1, true); e.preventDefault(); }
  });

  show(0);
  restart();
})();

/* ------------------------------------------------ release data */
const API = `https://api.github.com/repos/${REPO}/releases/latest`;
const SIZES = new Map();

function pretty(bytes) {
  if (!bytes && bytes !== 0) return '';
  if (bytes > 1024 * 1024) return (bytes / 1024 / 1024).toFixed(0) + ' MB';
  return (bytes / 1024).toFixed(0) + ' KB';
}

fetch(API, { headers: { Accept: 'application/vnd.github+json' } })
  .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
  .then((rel) => {
    const ver = (rel.tag_name || '').replace(/^v/, '');
    if (ver) {
      const v = document.getElementById('vertext');
      if (v) v.textContent = 'v' + ver;
      const fv = document.querySelector('.footer-ver');
      if (fv) fv.textContent = 'v' + ver;
      document.querySelectorAll('.ver-sync').forEach((el) => { el.textContent = 'v' + ver; });
    }
    for (const a of rel.assets || []) SIZES.set(a.name, a.size);
    document.querySelectorAll('.dl-card').forEach((card) => {
      const holder = card.querySelector('.dl-size');
      const asset = holder?.dataset.asset;
      // external mirrors (data-external) aren't in the GitHub release, skip them
      const external = card.querySelector('.dl-link')?.dataset.external === 'true';
      const size = !external && asset && SIZES.get(asset);
      if (size && holder) holder.textContent = pretty(size);
    });
  })
  .catch((code) => {
    /* 404 is the ONLY case where the direct URLs genuinely can't resolve 
       no release published yet. Anything else (API rate limit, ad blocker,
       network drop) leaves the buttons untouched: they point at
       …/releases/latest/download/<asset>, permanent direct-download URLs
       that work whenever a release exists. Never reroute on a failed check. */
    if (code !== 404) return;

    document.querySelectorAll('.dl-link').forEach((a) => {
      if (a.dataset.external === 'true') return;
      a.href = 'https://github.com/' + REPO + '/releases';
      const holder = a.querySelector('.dl-size');
      if (holder) holder.textContent = 'no release yet';
    });
    const note = document.getElementById('dlFallback');
    if (note) note.hidden = false;
  });

/* ------------------------------------------------ stats beacon
   Counters land in the KV store behind /api/track (admin page reads them).
   sendBeacon survives navigation, so a download click is counted even
   though the browser immediately leaves for GitHub. Failures are silent 
   analytics must never break the page. */
function beacon(payload) {
  try {
    const blob = new Blob([JSON.stringify(payload)], { type: 'application/json' });
    navigator.sendBeacon?.('/api/track', blob) ||
      fetch('/api/track', { method: 'POST', body: blob, keepalive: true }).catch(() => {});
  } catch { /* ignore */ }
}

beacon({ e: 'view' });

document.querySelectorAll('.dl-link').forEach((a) => {
  a.addEventListener('click', () => beacon({ e: 'click', a: a.dataset.asset || 'unknown' }));
});

/* ------------------------------------------------ copy donation account */
const copyAcct = document.getElementById('copyAcct');
copyAcct?.addEventListener('click', async () => {
  const num = (document.getElementById('supportAcct')?.textContent || '').trim();
  if (!num) return;
  try {
    await navigator.clipboard.writeText(num);
  } catch {
    const area = document.createElement('textarea');
    area.value = num;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.left = '-9999px';
    document.body.appendChild(area);
    area.select();
    try { document.execCommand('copy'); } catch { /* ignore */ }
    area.remove();
  }
  const label = copyAcct.textContent;
  copyAcct.textContent = 'Copied';
  copyAcct.classList.add('copied');
  setTimeout(() => {
    copyAcct.textContent = label;
    copyAcct.classList.remove('copied');
  }, 1600);
});

/* ------------------------------------------------ konami boost */
const KONAMI = ['ArrowUp','ArrowUp','ArrowDown','ArrowDown',
                'ArrowLeft','ArrowRight','ArrowLeft','ArrowRight','b','a'];
let kIdx = 0;

addEventListener('keydown', (e) => {
  const key = e.key.length === 1 ? e.key.toLowerCase() : e.key;
  kIdx = key === KONAMI[kIdx] ? kIdx + 1 : (key === KONAMI[0] ? 1 : 0);
  if (kIdx === KONAMI.length) {
    kIdx = 0;
    engageBoost();
  }
});

let boostTimer = null;
function engageBoost() {
  document.body.classList.add('boost');
  const flash = document.getElementById('turbo');
  flash?.classList.add('on');
  clearTimeout(boostTimer);
  boostTimer = setTimeout(disengageBoost, 5000);
}
function disengageBoost() {
  document.body.classList.remove('boost');
  document.getElementById('turbo')?.classList.remove('on');
}

/* ------------------------------------------------ christmas edition: snow + interactive santa */
(function christmas() {
  if (!document.body.classList.contains('xmas')) return;

  const canvas = document.getElementById('snowCanvas');
  const snowBtn = document.getElementById('snowBtn');
  const santaBtn = document.getElementById('santaPeek');
  const bubble = document.getElementById('santaBubble');
  const toast = document.getElementById('xmasToast');

  /* Snow toggle persisted in localStorage */
  let snowEnabled = true;
  try { snowEnabled = localStorage.getItem('odu-snow') !== 'off'; } catch { /* ignore */ }
  if (reduceMotion) snowEnabled = false;
  document.body.classList.toggle('snow-off', !snowEnabled);
  snowBtn?.setAttribute('aria-pressed', snowEnabled ? 'true' : 'false');

  let flurryUntil = 0;
  let rafId = 0;

  if (canvas && !reduceMotion) {
    const ctx = canvas.getContext('2d');
    let w = 0, h = 0, dpr = 1;
    const flakes = [];

    function resize() {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = window.innerWidth;
      h = window.innerHeight;
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const target = w < 720 ? 32 : 58;
      while (flakes.length < target) flakes.push(makeFlake(true));
      if (flakes.length > target) flakes.length = target;
    }

    function makeFlake(randomY) {
      const depth = 0.4 + Math.random() * 0.9;
      return {
        x: Math.random() * (w || 1200),
        y: randomY ? Math.random() * (h || 800) : -12,
        r: 1.4 + depth * 2.2,
        vy: 0.45 + depth * 0.85,
        vx: (Math.random() - 0.5) * 0.35,
        phase: Math.random() * Math.PI * 2,
        sway: 0.35 + Math.random() * 0.75,
        alpha: 0.35 + depth * 0.45
      };
    }

    let t = 0;
    function tick() {
      if (!snowEnabled || document.hidden) {
        rafId = 0;
        return;
      }
      t += 0.014;
      const now = performance.now();
      const boost = now < flurryUntil ? 2.1 : 1;
      const dark = document.body.classList.contains('dark');
      ctx.clearRect(0, 0, w, h);

      for (const f of flakes) {
        f.y += f.vy * boost;
        f.x += (f.vx + Math.sin(t + f.phase) * f.sway) * (boost > 1 ? 1.35 : 1);
        if (f.y > h + 10) {
          f.y = -10;
          f.x = Math.random() * w;
        }
        if (f.x > w + 10) f.x = -10;
        if (f.x < -10) f.x = w + 10;

        ctx.beginPath();
        ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
        ctx.fillStyle = dark
          ? `rgba(255, 255, 255, ${Math.min(0.92, f.alpha)})`
          : `rgba(186, 214, 232, ${Math.min(0.85, f.alpha * 0.95)})`;
        ctx.fill();

        if (!dark && f.r > 2.4) {
          ctx.beginPath();
          ctx.arc(f.x - 0.5, f.y - 0.5, f.r * 0.45, 0, Math.PI * 2);
          ctx.fillStyle = 'rgba(255, 255, 255, 0.9)';
          ctx.fill();
        }
      }
      rafId = requestAnimationFrame(tick);
    }

    function startSnow() {
      if (!snowEnabled || document.hidden || rafId) return;
      rafId = requestAnimationFrame(tick);
    }

    resize();
    addEventListener('resize', resize, { passive: true });
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        if (rafId) { cancelAnimationFrame(rafId); rafId = 0; }
      } else {
        startSnow();
      }
    });
    startSnow();

    snowBtn?.addEventListener('click', () => {
      snowEnabled = !snowEnabled;
      document.body.classList.toggle('snow-off', !snowEnabled);
      snowBtn.setAttribute('aria-pressed', snowEnabled ? 'true' : 'false');
      try { localStorage.setItem('odu-snow', snowEnabled ? 'on' : 'off'); } catch { /* ignore */ }
      if (snowEnabled) startSnow();
      else if (rafId) { cancelAnimationFrame(rafId); rafId = 0; ctx.clearRect(0, 0, w, h); }
    });
  } else {
    snowBtn?.addEventListener('click', () => {
      snowEnabled = !snowEnabled;
      document.body.classList.toggle('snow-off', !snowEnabled);
    });
  }

  /* Interactive Waving Santa */
  const greetings = [
    'Ho Ho Ho! Merry Christmas!',
    'Every GB wrapped & tracked!',
    '₦2,500 once. Santa approves!',
    'Zero cloud. 100% festive speed!',
    'Happy Holidays from ODU Tracker!'
  ];
  let gIdx = 0;
  let bubbleTimer = null;
  let toastTimer = null;

  function showGreeting(withToast) {
    const msg = greetings[gIdx % greetings.length];
    gIdx++;
    if (bubble) {
      bubble.textContent = msg;
      bubble.classList.add('show');
      clearTimeout(bubbleTimer);
      bubbleTimer = setTimeout(() => bubble.classList.remove('show'), 3600);
    }
    if (withToast && toast) {
      toast.textContent = msg;
      toast.classList.add('show');
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => toast.classList.remove('show'), 3000);
    }
  }

  santaBtn?.addEventListener('click', () => {
    flurryUntil = performance.now() + 3500;
    showGreeting(true);
  });
  santaBtn?.addEventListener('mouseenter', () => {
    if (bubble && !bubble.classList.contains('show')) {
      bubble.classList.add('show');
      clearTimeout(bubbleTimer);
      bubbleTimer = setTimeout(() => bubble.classList.remove('show'), 2600);
    }
  });

  // Friendly wave greeting shortly after first load
  setTimeout(() => showGreeting(false), 1200);
})();

/* ------------------------------------------------ interactive cockpit tabs, router hub tabs & float rail */
(function interactiveUI() {
  /* Hero Interactive Cockpit Simulator Tabs */
  const ctabs = [...document.querySelectorAll('[data-ctab]')];
  const cpanels = [...document.querySelectorAll('[data-cpanel]')];
  ctabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.ctab;
      ctabs.forEach((b) => {
        const on = b === btn;
        b.classList.toggle('on', on);
        b.setAttribute('aria-selected', on ? 'true' : 'false');
      });
      cpanels.forEach((p) => p.classList.toggle('on', p.dataset.cpanel === id));
    });
  });

  /* Unified Router Download Hub Tabs (MTN / FibreX / Airtel) */
  const rtabs = [...document.querySelectorAll('[data-router]')];
  const rpanels = [...document.querySelectorAll('[data-rpanel]')];
  function selectRouter(key) {
    if (!rtabs.length) return;
    rtabs.forEach((b) => {
      const on = b.dataset.router === key;
      b.classList.toggle('on', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    rpanels.forEach((p) => p.classList.toggle('on', p.dataset.rpanel === key));
  }
  rtabs.forEach((btn) => btn.addEventListener('click', () => selectRouter(btn.dataset.router)));
  document.querySelectorAll('[data-jump-router]').forEach((a) => {
    a.addEventListener('click', () => selectRouter(a.dataset.jumpRouter));
  });
  function syncRouterHash() {
    const h = location.hash.replace('#', '');
    if (h === 'fibrex' || h === 'airtel') selectRouter(h);
  }
  syncRouterHash();
  addEventListener('hashchange', syncRouterHash);

  /* Main-Site Holiday Film Player (16:9 Wide & 9:16 Reels + matching MP4 download) */
  const filmVideo = document.getElementById('homeFilm');
  const filmSrc   = document.getElementById('homeFilmSrc');
  const filmFrame = document.getElementById('filmFrame');
  const filmPlay  = document.getElementById('filmPlayBtn');
  const filmDl    = document.getElementById('filmDlBtn');
  const filmBtns  = [...document.querySelectorAll('[data-fratio]')];

  if (filmVideo && filmSrc && filmFrame) {
    function playFilm() {
      filmPlay?.classList.add('gone');
      filmVideo.controls = true;
      filmVideo.play().catch(() => {});
    }
    filmPlay?.addEventListener('click', playFilm);
    filmVideo.addEventListener('ended', () => {
      filmPlay?.classList.remove('gone');
    });

    filmBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        const ratio = btn.dataset.fratio; // '16x9' or '9x16'
        const isVert = ratio === '9x16';
        filmBtns.forEach((b) => b.classList.toggle('on', b === btn));
        filmFrame.classList.toggle('vertical', isVert);

        const file = `ODU-Tracker-Holiday-${ratio}.mp4`;
        const url = `/motion/exports/${file}`;
        const wasPlaying = !filmVideo.paused && !filmVideo.ended;
        filmVideo.poster = isVert ? '/motion/exports/film-poster-9x16.jpg' : '/motion/exports/film-poster.jpg';
        filmSrc.src = url;
        filmVideo.load();
        if (wasPlaying) {
          filmVideo.play().catch(() => {});
        } else {
          filmPlay?.classList.remove('gone');
        }
        if (filmDl) {
          filmDl.href = url;
          filmDl.download = file;
          filmDl.innerHTML = `<svg class="ico ico-sm"><use href="#ic-download"/></svg> Download ${isVert ? '9:16' : '16:9'} MP4`;
        }
      });
    });
  }

  /* Floating Quick-Jump Rail */
  const floatNav = document.getElementById('floatNav');
  if (floatNav) {
    const onScroll = () => floatNav.classList.toggle('show', window.scrollY > 420);
    onScroll();
    addEventListener('scroll', onScroll, { passive: true });
  }
})();
