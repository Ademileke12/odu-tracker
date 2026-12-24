/* ODU Tracker 13.5s Swiss Brand Motion Film + Real Mixkit Music & SFX Engine */
'use strict';

const BEATS = [
  { start: 0.0,  end: 1.6,  title: 'Beat 01 · Wordmark Stroke Intro',   theme: 'light', sfx: null      },
  { start: 1.6,  end: 3.2,  title: 'Beat 02 · Macro Vector Blueprint',  theme: 'dark',  sfx: 'whoosh'  },
  { start: 3.2,  end: 4.7,  title: 'Beat 03 · Interlocking Rings',      theme: 'dark',  sfx: 'pop'     },
  { start: 4.7,  end: 6.1,  title: 'Beat 04 · Winter Bokeh Match-Cut',  theme: 'dark',  sfx: 'whoosh'  },
  { start: 6.1,  end: 7.8,  title: 'Beat 05 · Minimal Phone + Radar',   theme: 'light', sfx: 'pop'     },
  { start: 7.8,  end: 9.3,  title: 'Beat 06 · Twin Telemetry Burst',    theme: 'dark',  sfx: 'pop'     },
  { start: 9.3,  end: 10.8, title: 'Beat 07 · 3D Aurora Holiday Pass',  theme: 'light', sfx: 'whoosh'  },
  { start: 10.8, end: 12.0, title: 'Beat 08 · Champagne Gold Tagline',  theme: 'light', sfx: 'pop'     },
  { start: 12.0, end: 13.5, title: 'Beat 09 · Holiday Launch Finale',   theme: 'light', sfx: 'sparkle' },
];
const TOTAL = BEATS[BEATS.length - 1].end;

const stage       = document.getElementById('stage');
const beatEls     = [...document.querySelectorAll('.beat')];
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

/* Draw beat divider ticks on timeline scrubber */
BEATS.slice(1).forEach((b) => {
  const m = document.createElement('i');
  m.style.left = ((b.start / TOTAL) * 100).toFixed(2) + '%';
  scrubMarks.appendChild(m);
});

/* Real Royalty-Free Mixkit Music & SFX Players */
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
  if (!soundEnabled) {
    if (!bgm.paused) bgm.pause();
    return;
  }
  if (!playing) {
    if (!bgm.paused) bgm.pause();
    return;
  }
  try {
    if (forceSeek || Math.abs((bgm.currentTime || 0) - curTime) > 0.28) {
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
  const wasPlayingAudio = soundEnabled && playing;
  bgm.pause();
  bgm.src = TRACKS[key];
  bgm.load();
  if (wasPlayingAudio) {
    bgm.addEventListener('canplay', () => syncBgm(true), { once: true });
    bgm.play().catch(() => {});
  }
}

/* Playback timeline state */
let playing = true;
let looping = true;
let curTime = 0;
let activeBeat = -1;
let lastFrame = performance.now();

function formatTime(sec) {
  const s = Math.max(0, Math.min(TOTAL, sec));
  const whole = Math.floor(s);
  const tenths = Math.floor((s - whole) * 10);
  return '00:' + String(whole).padStart(2, '0') + '.' + tenths;
}

function syncBeatAnimations(idx, localSec) {
  const el = beatEls[idx];
  if (!el || !el.getAnimations) return;
  try {
    const ms = Math.max(0, localSec * 1000);
    el.getAnimations({ subtree: true }).forEach((anim) => {
      if (anim.effect && anim.effect.getTiming().iterations === 1) {
        anim.currentTime = ms;
      }
    });
  } catch { /* ignore */ }
}

function activateBeat(idx, allowSfx) {
  if (idx === activeBeat) return;
  activeBeat = idx;
  beatEls.forEach((el, k) => {
    if (k === idx) {
      el.classList.remove('active');
      void el.offsetWidth;
      el.classList.add('active');
    } else {
      el.classList.remove('active');
    }
  });
  sbCards.forEach((c, k) => c.classList.toggle('active', k === idx));
  sceneLabel.textContent = BEATS[idx].title;
  if (allowSfx && BEATS[idx].sfx) fireSfx(BEATS[idx].sfx);
}

function renderTime(t, allowSfx, forceSyncAnim) {
  curTime = Math.max(0, Math.min(TOTAL, t));
  let idx = BEATS.findIndex((b) => curTime >= b.start && curTime < b.end);
  if (idx === -1) idx = BEATS.length - 1;

  const changed = idx !== activeBeat;
  activateBeat(idx, allowSfx);
  const localT = curTime - BEATS[idx].start;
  if (forceSyncAnim || (changed && localT > 0.12)) {
    syncBeatAnimations(idx, localT);
  }
  scrubFill.style.width = ((curTime / TOTAL) * 100).toFixed(2) + '%';
  timeNowEl.textContent = formatTime(curTime);
}

function seekToTime(sec, forceBgm) {
  activeBeat = -1;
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

/* URL query preview support (?beat=2&offset=0.9&ratio=vertical) */
try {
  const qs = new URLSearchParams(location.search);
  if (qs.get('ratio') === 'vertical') {
    stage.classList.add('vertical');
    ratioVert.classList.add('on');
    ratioWide.classList.remove('on');
  }
  const b = parseInt(qs.get('beat'), 10);
  if (!Number.isNaN(b) && b >= 1 && b <= BEATS.length) {
    const off = parseFloat(qs.get('offset') || '0.02') || 0.02;
    curTime = BEATS[b - 1].start + Math.max(0.02, off);
    audioBanner?.classList.add('hidden');
  }
} catch { /* ignore */ }

renderTime(curTime, false, true);

/* Master rAF loop */
function loop(now) {
  const dt = Math.max(0, Math.min(0.1, (now - lastFrame) / 1000));
  lastFrame = now;
  if (playing) {
    let next = curTime + dt;
    if (next >= TOTAL) {
      if (looping) {
        activeBeat = -1;
        next = 0;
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

/* UI Event Listeners */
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
});
ratioVert.addEventListener('click', () => {
  stage.classList.add('vertical');
  ratioVert.classList.add('on');
  ratioWide.classList.remove('on');
});

recordBtn.addEventListener('click', () => {
  document.body.classList.add('record-mode');
  if (!soundEnabled) enableSound(true);
  else { seekToTime(0, true); setPlaying(true); }
});
exitRecord.addEventListener('click', () => {
  document.body.classList.remove('record-mode');
});

sbCards.forEach((btn) => {
  btn.addEventListener('click', () => {
    const idx = parseInt(btn.dataset.jump, 10);
    seekToTime(BEATS[idx].start + 0.02, true);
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
    const idx = parseInt(e.key, 10) - 1;
    if (BEATS[idx]) { seekToTime(BEATS[idx].start + 0.02, true); if (!playing) setPlaying(true); }
  }
});

/* Subtle Holiday Snow Dust inside Stage (adapts to light/dark beats, ResizeObserver-safe) */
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
  const count = sw < 460 ? 22 : 34;
  while (flakes.length < count) {
    flakes.push({
      x: Math.random() * sw,
      y: Math.random() * sh,
      r: 1.0 + Math.random() * 1.9,
      vy: 0.35 + Math.random() * 0.75,
      phase: Math.random() * Math.PI * 2,
    });
  }
  if (flakes.length > count) flakes.length = count;
}

if (snowCanvas && sctx) {
  resizeSnow();
  addEventListener('resize', resizeSnow, { passive: true });
  if (typeof ResizeObserver !== 'undefined') {
    new ResizeObserver(resizeSnow).observe(stage);
  }
  let st = 0;
  function snowLoop() {
    if (playing) {
      st += 0.016;
      const dark = BEATS[activeBeat]?.theme === 'dark';
      sctx.clearRect(0, 0, sw, sh);
      // Keep beats 1 & 2 pure blueprint/editorial, soft snow from Beat 3 onwards
      if (activeBeat >= 2) {
        for (const f of flakes) {
          f.y += f.vy;
          f.x += Math.sin(st + f.phase) * 0.4;
          if (f.y > sh + 6) { f.y = -6; f.x = Math.random() * sw; }
          if (f.x > sw + 6) f.x = -6;
          if (f.x < -6) f.x = sw + 6;
          sctx.beginPath();
          sctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
          sctx.fillStyle = dark ? 'rgba(255,255,255,0.42)' : 'rgba(5,22,46,0.12)';
          sctx.fill();
        }
      }
    }
    requestAnimationFrame(snowLoop);
  }
  requestAnimationFrame(snowLoop);
}
