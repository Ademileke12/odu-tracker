/* ODU Tracker 28.5s Original Christmas Motion Film + Real Mixkit Audio Engine */
'use strict';

const SCENES = [
  { start: 0.0,  end: 2.6,  title: 'Scene 01 · The Data Drain',          theme: 'dark',  sfx: null      },
  { start: 2.6,  end: 5.2,  title: 'Scene 02 · ODU Logo Blueprint',      theme: 'dark',  sfx: 'whoosh'  },
  { start: 5.2,  end: 7.8,  title: 'Scene 03 · ODU Tracker Reveal',      theme: 'light', sfx: 'sparkle' },
  { start: 7.8,  end: 10.8, title: 'Scene 04 · Live Usage & Burn-Rate',  theme: 'light', sfx: 'whoosh'  },
  { start: 10.8, end: 13.8, title: 'Scene 05 · Nicknames & Bedtime',     theme: 'dark',  sfx: 'pop'     },
  { start: 13.8, end: 16.6, title: 'Scene 06 · Threat & 1-Tap Soft Cut', theme: 'dark',  sfx: 'pop'     },
  { start: 16.6, end: 19.6, title: 'Scene 07 · 5G Tower Alignment',      theme: 'dark',  sfx: 'whoosh'  },
  { start: 19.6, end: 22.6, title: 'Scene 08 · Offline QR Vouchers',     theme: 'light', sfx: 'pop'     },
  { start: 22.6, end: 25.2, title: 'Scene 09 · Every OS & PC Updates',   theme: 'dark',  sfx: 'whoosh'  },
  { start: 25.2, end: 28.5, title: 'Scene 10 · ₦2,500 Holiday Finale',   theme: 'light', sfx: 'sparkle' },
];
const TOTAL = SCENES[SCENES.length - 1].end;

const stage       = document.getElementById('stage');
const sceneEls    = [...document.querySelectorAll('.scene')];
const sbCards     = [...document.querySelectorAll('.sb-card')];
const scrubEl     = document.getElementById('scrubber');
const scrubFill   = document.getElementById('scrubFill');
const scrubMarks  = document.getElementById('scrubMarks');
const timeNowEl   = document.getElementById('timeNow');
const sceneLabel  = document.getElementById('sceneLabel');
const playBtn     = document.getElementById('playBtn');
const restartBtn  = document.getElementById('restartBtn');
const loopBtn     = document.getElementById('loopBtn');
const ratioWide   = document.getElementById('ratioWide');
const ratioVert   = document.getElementById('ratioVert');
const trkHoliday  = document.getElementById('trkHoliday');
const trkHouse    = document.getElementById('trkHouse');
const soundBtn    = document.getElementById('soundBtn');
const audioBanner = document.getElementById('audioBanner');
const recordBtn   = document.getElementById('recordBtn');
const exitRecord  = document.getElementById('exitRecord');
const dlVideoBtn  = document.getElementById('dlVideoBtn');
const dlVideoBtn2 = document.getElementById('dlVideoBtn2');

function updateDownloadLinks() {
  const ratioKey = stage.classList.contains('vertical') ? '9x16' : '16x9';
  const ratioLbl = ratioKey === '9x16' ? '9:16' : '16:9';
  const trackTag = currentTrackKey === 'house' ? 'Tech' : 'Holiday';
  const fileName = `ODU-Tracker-${trackTag}-${ratioKey}.mp4`;
  const url = `/motion/exports/${fileName}`;
  if (dlVideoBtn) {
    dlVideoBtn.href = url;
    dlVideoBtn.download = fileName;
    dlVideoBtn.textContent = `↓ Download ${ratioLbl} MP4`;
  }
  if (dlVideoBtn2) {
    dlVideoBtn2.href = url;
    dlVideoBtn2.download = fileName;
    dlVideoBtn2.textContent = `↓ Save ${ratioLbl} Video`;
  }
}

/* Live dynamic counters inside scenes */
const sc1Gb   = document.getElementById('sc1Gb');
const sc4Gb   = document.getElementById('sc4Gb');
const sc6Btn  = document.getElementById('sc6Btn');
const sc7Dbm  = document.getElementById('sc7Dbm');
const sc7Mbps = document.getElementById('sc7Mbps');
const sc8Rev  = document.getElementById('sc8Rev');

SCENES.slice(1).forEach((s) => {
  const m = document.createElement('i');
  m.style.left = ((s.start / TOTAL) * 100).toFixed(2) + '%';
  scrubMarks.appendChild(m);
});

/* Real Royalty-Free Mixkit Audio Engine */
const TRACKS = {
  holiday: '/motion/audio/holiday-groove.mp3',
  house:   '/motion/audio/tech-house.mp3',
};
let currentTrackKey = 'holiday';
let soundEnabled = false;

const bgm = new Audio(TRACKS.holiday);
bgm.preload = 'auto';
bgm.volume = 0.72;

const sfxPool = {
  whoosh:  new Audio('/motion/audio/sfx-whoosh.mp3'),
  pop:     new Audio('/motion/audio/sfx-pop.mp3'),
  sparkle: new Audio('/motion/audio/sfx-sparkle.mp3'),
};
Object.values(sfxPool).forEach((a) => { a.preload = 'auto'; a.volume = 0.48; });

function fireSfx(key) {
  if (!soundEnabled || !key || !sfxPool[key]) return;
  try {
    const a = sfxPool[key];
    a.currentTime = 0;
    a.play().catch(() => {});
  } catch { /* ignore */ }
}

function syncBgm(forceSeek) {
  if (!soundEnabled || !playing) {
    if (!bgm.paused) bgm.pause();
    return;
  }
  try {
    if (forceSeek || Math.abs((bgm.currentTime || 0) - curTime) > 0.30) {
      bgm.currentTime = Math.min(curTime, Math.max(0, (bgm.duration || TOTAL) - 0.05));
    }
    if (bgm.paused) bgm.play().catch(() => {});
  } catch { /* ignore */ }
}

function enableSound(restartFromZero) {
  soundEnabled = true;
  soundBtn.classList.add('active');
  soundBtn.textContent = 'Music: On';
  audioBanner?.classList.add('hidden');
  if (restartFromZero) {
    seekToTime(0, true);
    setPlaying(true);
  } else {
    syncBgm(true);
  }
}

function disableSound() {
  soundEnabled = false;
  soundBtn.classList.remove('active');
  soundBtn.textContent = 'Music: Off';
  try { bgm.pause(); } catch { /* ignore */ }
}

function switchTrack(key) {
  if (!TRACKS[key] || currentTrackKey === key) return;
  currentTrackKey = key;
  trkHoliday.classList.toggle('on', key === 'holiday');
  trkHouse.classList.toggle('on', key === 'house');
  updateDownloadLinks();
  const activeAudio = soundEnabled && playing;
  bgm.pause();
  bgm.src = TRACKS[key];
  bgm.load();
  if (activeAudio) {
    bgm.addEventListener('canplay', () => syncBgm(true), { once: true });
    bgm.play().catch(() => {});
  }
}

/* Playback Timeline */
let playing = true;
let looping = true;
let curTime = 0;
let activeScene = -1;
let lastFrame = performance.now();

function formatTime(sec) {
  const s = Math.max(0, Math.min(TOTAL, sec));
  const w = Math.floor(s);
  const t = Math.floor((s - w) * 10);
  return '00:' + String(w).padStart(2, '0') + '.' + t;
}

function easeOutCubic(x) {
  const c = Math.max(0, Math.min(1, x));
  return 1 - Math.pow(1 - c, 3);
}

function updateCounters(idx, localT) {
  if (idx === 0 && sc1Gb) {
    const p = Math.max(0, Math.min(1, (localT - 0.15) / 1.65));
    const val = 100 * (1 - p * p);
    sc1Gb.textContent = val.toFixed(1);
    sc1Gb.classList.toggle('crit', val < 18);
  } else if (idx === 3 && sc4Gb) {
    const p = easeOutCubic((localT - 0.35) / 1.35);
    sc4Gb.textContent = (p * 84.2).toFixed(1);
  } else if (idx === 5 && sc6Btn) {
    sc6Btn.textContent = localT >= 1.45 ? 'PAUSED · 1H' : 'SOFT CUT · 1H';
  } else if (idx === 6) {
    const sig = easeOutCubic((localT - 0.30) / 1.65);
    if (sc7Dbm) sc7Dbm.textContent = Math.round(-98 + sig * 26) + ' dBm';
    const spd = easeOutCubic((localT - 0.40) / 1.50);
    if (sc7Mbps) sc7Mbps.textContent = (spd * 128.4).toFixed(1);
  } else if (idx === 7 && sc8Rev) {
    const rp = easeOutCubic((localT - 0.85) / 1.35);
    sc8Rev.textContent = '₦' + (Math.round(rp * 56) * 1000).toLocaleString('en-NG');
  }
}

function syncSceneAnimations(idx, localSec, includeInfinite) {
  const el = sceneEls[idx];
  if (!el || !el.getAnimations) return;
  try {
    const ms = Math.max(0, localSec * 1000);
    el.getAnimations({ subtree: true }).forEach((anim) => {
      const iters = anim.effect && anim.effect.getTiming().iterations;
      if (includeInfinite || iters === 1) {
        anim.currentTime = ms;
        if (includeInfinite) anim.pause();
      }
    });
  } catch { /* ignore */ }
}

function activateScene(idx, allowSfx) {
  if (idx === activeScene) return;
  activeScene = idx;
  sceneEls.forEach((el, k) => {
    if (k === idx) {
      el.classList.remove('active');
      void el.offsetWidth;
      el.classList.add('active');
    } else {
      el.classList.remove('active');
    }
  });
  sbCards.forEach((c, k) => c.classList.toggle('active', k === idx));
  sceneLabel.textContent = SCENES[idx].title;
  if (allowSfx && SCENES[idx].sfx) fireSfx(SCENES[idx].sfx);
}

function renderTime(t, allowSfx, forceSyncAnim) {
  curTime = Math.max(0, Math.min(TOTAL, t));
  let idx = SCENES.findIndex((s) => curTime >= s.start && curTime < s.end);
  if (idx === -1) idx = SCENES.length - 1;

  const changed = idx !== activeScene;
  activateScene(idx, allowSfx);
  const localT = curTime - SCENES[idx].start;
  updateCounters(idx, localT);
  if (forceSyncAnim || (changed && localT > 0.12)) {
    syncSceneAnimations(idx, localT);
  }
  scrubFill.style.width = ((curTime / TOTAL) * 100).toFixed(2) + '%';
  timeNowEl.textContent = formatTime(curTime);
}

function seekToTime(sec, forceBgm) {
  activeScene = -1;
  renderTime(sec, false, true);
  lastFrame = performance.now();
  if (forceBgm) syncBgm(true);
}

function setPlaying(state) {
  playing = state;
  stage.classList.toggle('paused', !playing);
  playBtn.textContent = playing ? 'Pause' : 'Play';
  lastFrame = performance.now();
  syncBgm(false);
}

/* URL preview & deterministic headless export mode (?export=1&ratio=vertical) */
let exportMode = false;
try {
  const qs = new URLSearchParams(location.search);
  if (qs.get('ratio') === 'vertical') {
    stage.classList.add('vertical');
    ratioVert.classList.add('on');
    ratioWide.classList.remove('on');
  }
  if (qs.get('export') === '1') {
    exportMode = true;
    document.body.classList.add('export-mode');
    playing = false;
  }
  const sc = parseInt(qs.get('scene'), 10);
  if (!Number.isNaN(sc) && sc >= 1 && sc <= SCENES.length) {
    const off = parseFloat(qs.get('offset') || '0.02') || 0.02;
    curTime = SCENES[sc - 1].start + Math.max(0.02, off);
    audioBanner?.classList.add('hidden');
  }
} catch { /* ignore */ }

updateDownloadLinks();
renderTime(curTime, false, true);

/* Master rAF loop */
function loop(now) {
  const dt = Math.max(0, Math.min(0.1, (now - lastFrame) / 1000));
  lastFrame = now;
  if (playing && !exportMode) {
    const next = curTime + dt;
    if (next >= TOTAL) {
      if (looping) {
        activeScene = -1;
        renderTime(0, true, false);
        syncBgm(true);
      } else {
        renderTime(TOTAL, false, false);
        setPlaying(false);
      }
    } else {
      renderTime(next, true, false);
      if (soundEnabled && bgm.paused) syncBgm(false);
    }
  }
  requestAnimationFrame(loop);
}
requestAnimationFrame(loop);

/* Controls */
audioBanner?.addEventListener('click', () => enableSound(true));
soundBtn.addEventListener('click', () => (soundEnabled ? disableSound() : enableSound(false)));
trkHoliday.addEventListener('click', () => { switchTrack('holiday'); if (!soundEnabled) enableSound(true); });
trkHouse.addEventListener('click', () => { switchTrack('house'); if (!soundEnabled) enableSound(true); });

playBtn.addEventListener('click', () => {
  if (!playing && curTime >= TOTAL - 0.05) {
    seekToTime(0, true);
    setPlaying(true);
  } else {
    setPlaying(!playing);
  }
});

restartBtn.addEventListener('click', () => {
  seekToTime(0, true);
  setPlaying(true);
});

loopBtn.addEventListener('click', () => {
  looping = !looping;
  loopBtn.classList.toggle('active', looping);
  loopBtn.textContent = looping ? 'Loop: On' : 'Loop: Off';
});

ratioWide.addEventListener('click', () => {
  stage.classList.remove('vertical');
  ratioWide.classList.add('on');
  ratioVert.classList.remove('on');
  updateDownloadLinks();
});
ratioVert.addEventListener('click', () => {
  stage.classList.add('vertical');
  ratioVert.classList.add('on');
  ratioWide.classList.remove('on');
  updateDownloadLinks();
});

recordBtn.addEventListener('click', () => {
  document.body.classList.add('record-mode');
  if (!soundEnabled) enableSound(true);
  else { seekToTime(0, true); setPlaying(true); }
});
exitRecord.addEventListener('click', () => document.body.classList.remove('record-mode'));

sbCards.forEach((btn) => {
  btn.addEventListener('click', () => {
    const idx = parseInt(btn.dataset.jump, 10);
    seekToTime(SCENES[idx].start + 0.02, true);
    if (!playing) setPlaying(true);
  });
});

scrubEl.addEventListener('click', (e) => {
  const rect = scrubEl.getBoundingClientRect();
  const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
  seekToTime(ratio * TOTAL, true);
});

addEventListener('keydown', (e) => {
  if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;
  if (e.code === 'Space') { e.preventDefault(); playBtn.click(); }
  else if (e.key === 'r' || e.key === 'R') { restartBtn.click(); }
  else if (e.key === 'm' || e.key === 'M') { soundBtn.click(); }
  else if (e.key === 'Escape') { document.body.classList.remove('record-mode'); }
  else if (e.key >= '1' && e.key <= '9') {
    seekToTime(SCENES[parseInt(e.key, 10) - 1].start + 0.02, true);
    if (!playing) setPlaying(true);
  } else if (e.key === '0') {
    seekToTime(SCENES[9].start + 0.02, true);
    if (!playing) setPlaying(true);
  }
});

/* Subtle Stage Snowfall (ResizeObserver-safe, skips CAD Blueprint Scene 02) */
const snowCanvas = document.getElementById('stageSnow');
const sctx = snowCanvas ? snowCanvas.getContext('2d') : null;
let sw = 0, sh = 0;
const flakes = [];

function resizeSnow() {
  if (!snowCanvas || !sctx) return;
  const r = stage.getBoundingClientRect();
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  sw = r.width || 800;
  sh = r.height || 450;
  snowCanvas.width = Math.round(sw * dpr);
  snowCanvas.height = Math.round(sh * dpr);
  sctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const count = sw < 460 ? 22 : 36;
  while (flakes.length < count) {
    flakes.push({
      x: Math.random() * sw,
      y: Math.random() * sh,
      r: 1.0 + Math.random() * 1.9,
      vy: 0.35 + Math.random() * 0.78,
      phase: Math.random() * Math.PI * 2,
    });
  }
  if (flakes.length > count) flakes.length = count;
}

if (snowCanvas && sctx) {
  resizeSnow();
  addEventListener('resize', resizeSnow, { passive: true });
  if (typeof ResizeObserver !== 'undefined') new ResizeObserver(resizeSnow).observe(stage);
  let st = 0;
  function drawSnowAt(timeSec) {
    const dark = SCENES[activeScene]?.theme === 'dark';
    sctx.clearRect(0, 0, sw, sh);
    if (activeScene === 1) return;
    for (let i = 0; i < flakes.length; i++) {
      const f = flakes[i];
      const y = ((f.y + timeSec * f.vy * 42) % (sh + 12)) - 6;
      const x = ((f.x + Math.sin(timeSec * 1.1 + f.phase) * 18) % (sw + 12) + (sw + 12)) % (sw + 12) - 6;
      sctx.beginPath();
      sctx.arc(x, y, f.r, 0, Math.PI * 2);
      sctx.fillStyle = dark ? 'rgba(255,255,255,0.44)' : 'rgba(18,18,16,0.12)';
      sctx.fill();
    }
  }

  /* Deterministic exporter hook for headless 30fps MP4 rendering */
  window.__stepFrame = function(tSec) {
    curTime = Math.max(0, Math.min(TOTAL, tSec));
    let idx = SCENES.findIndex((s) => curTime >= s.start && curTime < s.end);
    if (idx === -1) idx = SCENES.length - 1;
    if (idx !== activeScene) {
      activateScene(idx, false);
    }
    const localT = curTime - SCENES[idx].start;
    updateCounters(idx, localT);
    syncSceneAnimations(idx, localT, true);
    drawSnowAt(curTime);
    return idx;
  };

  function snowLoop() {
    if (playing && !exportMode) {
      st += 0.016;
      const dark = SCENES[activeScene]?.theme === 'dark';
      sctx.clearRect(0, 0, sw, sh);
      if (activeScene !== 1) {
        for (const f of flakes) {
          f.y += f.vy;
          f.x += Math.sin(st + f.phase) * 0.4;
          if (f.y > sh + 6) { f.y = -6; f.x = Math.random() * sw; }
          if (f.x > sw + 6) f.x = -6;
          if (f.x < -6) f.x = sw + 6;
          sctx.beginPath();
          sctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
          sctx.fillStyle = dark ? 'rgba(255,255,255,0.44)' : 'rgba(18,18,16,0.12)';
          sctx.fill();
        }
      }
    }
    requestAnimationFrame(snowLoop);
  }
  requestAnimationFrame(snowLoop);
}
