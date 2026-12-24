/* ODU Tracker Christmas Motion Graphics Timeline & Audio Engine */
'use strict';

const SCENES = [
  { start: 0.0,  end: 4.5,  bug: 'SC 01 · HOOK',      title: 'Scene 01 · The December Data Mystery',  theme: 'dark'  },
  { start: 4.5,  end: 9.5,  bug: 'SC 02 · REVEAL',    title: 'Scene 02 · ODU Tracker Reveal',         theme: 'light' },
  { start: 9.5,  end: 15.0, bug: 'SC 03 · TELEMETRY', title: 'Scene 03 · Live 3D Cockpit & 5G Radar', theme: 'dark'  },
  { start: 15.0, end: 20.0, bug: 'SC 04 · CONTROL',   title: 'Scene 04 · Nicknames & Soft Cut',       theme: 'light' },
  { start: 20.0, end: 25.0, bug: 'SC 05 · VOUCHERS',  title: 'Scene 05 · Offline QR Gift Voucher',    theme: 'dark'  },
  { start: 25.0, end: 30.5, bug: 'SC 06 · FINALE',    title: 'Scene 06 · ₦2,500 Once · Finale',       theme: 'light' },
];
const TOTAL = SCENES[SCENES.length - 1].end;

const stage      = document.getElementById('stage');
const sceneEls   = [...document.querySelectorAll('.scene')];
const sbCards    = [...document.querySelectorAll('.sb-card')];
const wipeEl     = document.getElementById('wipe');
const bugTxt     = document.getElementById('bugTxt');
const scrubEl    = document.getElementById('scrubber');
const scrubFill  = document.getElementById('scrubFill');
const scrubMarks = document.getElementById('scrubMarks');
const timeNowEl  = document.getElementById('timeNow');
const sceneLabel = document.getElementById('sceneLabel');
const playBtn    = document.getElementById('playBtn');
const restartBtn = document.getElementById('restartBtn');
const loopBtn    = document.getElementById('loopBtn');
const ratioWide  = document.getElementById('ratioWide');
const ratioVert  = document.getElementById('ratioVert');
const soundBtn   = document.getElementById('soundBtn');
const recordBtn  = document.getElementById('recordBtn');
const exitRecord = document.getElementById('exitRecord');

/* Dynamic live counters inside scenes */
const s1Num  = document.getElementById('s1Num');
const s3Mbps = document.getElementById('s3Mbps');
const s3Dbm  = document.getElementById('s3Dbm');
const s4Risk = document.getElementById('s4Risk');
const s5Rev  = document.getElementById('s5Rev');

/* Draw scene boundary ticks on scrubber */
SCENES.slice(1).forEach((s) => {
  const m = document.createElement('i');
  m.style.left = ((s.start / TOTAL) * 100).toFixed(2) + '%';
  scrubMarks.appendChild(m);
});

/* Optional Web Audio Holiday Motion Soundscape (zero external files) */
let audioCtx = null;
let soundOn = false;

function ensureAudio() {
  if (!audioCtx) {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (Ctx) audioCtx = new Ctx();
  }
  if (audioCtx && audioCtx.state === 'suspended') audioCtx.resume();
}

function playTone(freq, dur, type, vol, delay) {
  if (!soundOn || !audioCtx) return;
  const t0 = audioCtx.currentTime + (delay || 0);
  const osc = audioCtx.createOscillator();
  const g = audioCtx.createGain();
  osc.type = type || 'sine';
  osc.frequency.setValueAtTime(freq, t0);
  g.gain.setValueAtTime(0.0001, t0);
  g.gain.exponentialRampToValueAtTime(vol || 0.08, t0 + 0.015);
  g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
  osc.connect(g);
  g.connect(audioCtx.destination);
  osc.start(t0);
  osc.stop(t0 + dur + 0.02);
}

function playSceneCue(idx) {
  if (!soundOn) return;
  ensureAudio();
  if (idx === 0) {
    playTone(220, 0.35, 'triangle', 0.06, 0);
    playTone(185, 0.4, 'triangle', 0.05, 0.3);
  } else if (idx === 1) {
    // Festive bright glockenspiel reveal (C5 - E5 - G5 - C6)
    [523.25, 659.25, 783.99, 1046.5].forEach((f, k) => playTone(f, 0.55, 'sine', 0.07, k * 0.1));
  } else if (idx === 2) {
    playTone(392.0, 0.35, 'sine', 0.06, 0);
    playTone(587.33, 0.45, 'sine', 0.06, 0.14);
  } else if (idx === 3) {
    playTone(440, 0.25, 'sine', 0.05, 0);
    playTone(329.63, 0.25, 'triangle', 0.07, 2.35);
  } else if (idx === 4) {
    [587.33, 739.99, 880].forEach((f, k) => playTone(f, 0.4, 'sine', 0.06, k * 0.09));
  } else if (idx === 5) {
    // Warm Christmas major 9 finale arpeggio
    [523.25, 659.25, 783.99, 987.77, 1174.66, 1046.5].forEach((f, k) =>
      playTone(f, 0.85, 'sine', 0.075, k * 0.11)
    );
  }
}

/* Playback state */
let playing = true;
let looping = true;
let curTime = 0;
let activeScene = -1;
let lastFrame = performance.now();

function formatTime(sec) {
  const s = Math.max(0, Math.min(TOTAL, sec));
  const whole = Math.floor(s);
  const tenths = Math.floor((s - whole) * 10);
  return '00:' + String(whole).padStart(2, '0') + '.' + tenths;
}

function triggerWipe() {
  wipeEl.classList.remove('go');
  void wipeEl.offsetWidth;
  wipeEl.classList.add('go');
}

function activateScene(idx, withWipe) {
  if (idx === activeScene) return;
  const prev = activeScene;
  activeScene = idx;

  if (withWipe && prev !== -1) triggerWipe();

  sceneEls.forEach((el, k) => {
    if (k === idx) {
      el.classList.remove('active');
      void el.offsetWidth; // cleanly restart CSS keyframe animations
      el.classList.add('active');
    } else {
      el.classList.remove('active');
    }
  });

  sbCards.forEach((c, k) => c.classList.toggle('active', k === idx));
  bugTxt.textContent = SCENES[idx].bug;
  sceneLabel.textContent = SCENES[idx].title;
  playSceneCue(idx);
}

function easeOutCubic(x) {
  return 1 - Math.pow(1 - Math.max(0, Math.min(1, x)), 3);
}

function updateSceneCounters(idx, localT) {
  if (idx === 0 && s1Num) {
    const p = Math.max(0, Math.min(1, (localT - 0.25) / 2.0));
    const val = 100 * (1 - p * p);
    s1Num.textContent = val.toFixed(1);
    s1Num.classList.toggle('crit', val < 18);
  } else if (idx === 2) {
    const sp = easeOutCubic((localT - 0.45) / 1.8);
    if (s3Mbps) s3Mbps.textContent = (sp * 128.4).toFixed(1);
    const sig = easeOutCubic((localT - 0.95) / 2.2);
    if (s3Dbm) s3Dbm.textContent = Math.round(-96 + sig * 24) + ' dBm';
  } else if (idx === 3 && s4Risk) {
    s4Risk.textContent = localT >= 2.45 ? 'PAUSED · 1H' : 'HIGH RISK';
  } else if (idx === 4 && s5Rev) {
    const rp = easeOutCubic((localT - 1.55) / 1.6);
    const amt = Math.round(rp * 56) * 1000;
    s5Rev.textContent = '₦' + amt.toLocaleString('en-NG');
  }
}

function syncSceneAnimations(idx, localSec) {
  const el = sceneEls[idx];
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

function renderTime(t, withWipe, forceSyncAnim) {
  curTime = Math.max(0, Math.min(TOTAL, t));
  let idx = SCENES.findIndex((s) => curTime >= s.start && curTime < s.end);
  if (idx === -1) idx = SCENES.length - 1;

  const changed = idx !== activeScene;
  activateScene(idx, withWipe);
  const localT = curTime - SCENES[idx].start;
  updateSceneCounters(idx, localT);
  if (forceSyncAnim || (changed && localT > 0.15)) {
    syncSceneAnimations(idx, localT);
  }

  scrubFill.style.width = ((curTime / TOTAL) * 100).toFixed(2) + '%';
  timeNowEl.textContent = formatTime(curTime);
}

function seekToScene(idx) {
  const target = SCENES[idx] ? SCENES[idx].start + 0.02 : 0;
  activeScene = -1; // force replay animation cleanly
  renderTime(target, false);
  lastFrame = performance.now();
}

function setPlaying(state) {
  playing = state;
  stage.classList.toggle('paused', !playing);
  playBtn.textContent = playing ? 'Pause' : 'Play';
  lastFrame = performance.now();
}

/* URL query preview support (?scene=2&ratio=vertical&offset=2.6) */
try {
  const qs = new URLSearchParams(location.search);
  if (qs.get('ratio') === 'vertical') {
    stage.classList.add('vertical');
    ratioVert.classList.add('on');
    ratioWide.classList.remove('on');
  }
  const sc = parseInt(qs.get('scene'), 10);
  if (!Number.isNaN(sc) && sc >= 1 && sc <= SCENES.length) {
    const off = parseFloat(qs.get('offset') || '0.02') || 0.02;
    curTime = SCENES[sc - 1].start + Math.max(0.02, off);
  }
} catch { /* ignore */ }

renderTime(curTime, false, true);

/* Main rAF loop */
function loop(now) {
  const dt = Math.max(0, Math.min(0.1, (now - lastFrame) / 1000));
  lastFrame = now;
  if (playing) {
    let next = curTime + dt;
    if (next >= TOTAL) {
      if (looping) {
        activeScene = -1;
        next = 0;
      } else {
        next = TOTAL;
        setPlaying(false);
      }
    }
    renderTime(next, true);
  }
  requestAnimationFrame(loop);
}
requestAnimationFrame(loop);

/* Controls */
playBtn.addEventListener('click', () => {
  if (!playing && curTime >= TOTAL - 0.05) {
    seekToScene(0);
    setPlaying(true);
  } else {
    setPlaying(!playing);
  }
});

restartBtn.addEventListener('click', () => {
  seekToScene(0);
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
  resizeSnow();
});
ratioVert.addEventListener('click', () => {
  stage.classList.add('vertical');
  ratioVert.classList.add('on');
  ratioWide.classList.remove('on');
  resizeSnow();
});

soundBtn.addEventListener('click', () => {
  soundOn = !soundOn;
  if (soundOn) {
    ensureAudio();
    playTone(783.99, 0.3, 'sine', 0.07, 0);
  }
  soundBtn.classList.toggle('active', soundOn);
  soundBtn.textContent = soundOn ? 'Sound: On' : 'Sound: Off';
});

recordBtn.addEventListener('click', () => {
  document.body.classList.add('record-mode');
  seekToScene(0);
  setPlaying(true);
  setTimeout(resizeSnow, 80);
});
exitRecord.addEventListener('click', () => {
  document.body.classList.remove('record-mode');
  setTimeout(resizeSnow, 80);
});

sbCards.forEach((btn) => {
  btn.addEventListener('click', () => {
    seekToScene(parseInt(btn.dataset.jump, 10));
    if (!playing) setPlaying(true);
  });
});

scrubEl.addEventListener('click', (e) => {
  const rect = scrubEl.getBoundingClientRect();
  const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
  activeScene = -1;
  renderTime(ratio * TOTAL, false, true);
});

addEventListener('keydown', (e) => {
  if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;
  if (e.code === 'Space') { e.preventDefault(); playBtn.click(); }
  else if (e.key === 'r' || e.key === 'R') { restartBtn.click(); }
  else if (e.key === 'Escape') { document.body.classList.remove('record-mode'); }
  else if (e.key >= '1' && e.key <= '6') { seekToScene(parseInt(e.key, 10) - 1); }
});

/* Stage Canvas Snowfall (auto-adapts flake contrast to active scene theme) */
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
  const count = sw < 480 ? 28 : 48;
  while (flakes.length < count) {
    flakes.push({
      x: Math.random() * sw,
      y: Math.random() * sh,
      r: 1.2 + Math.random() * 2.4,
      vy: 0.4 + Math.random() * 0.9,
      phase: Math.random() * Math.PI * 2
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
      st += 0.018;
      const darkScene = SCENES[activeScene]?.theme === 'dark';
      sctx.clearRect(0, 0, sw, sh);
      for (const f of flakes) {
        f.y += f.vy;
        f.x += Math.sin(st + f.phase) * 0.45;
        if (f.y > sh + 8) { f.y = -8; f.x = Math.random() * sw; }
        if (f.x > sw + 8) f.x = -8;
        if (f.x < -8) f.x = sw + 8;
        sctx.beginPath();
        sctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
        sctx.fillStyle = darkScene
          ? 'rgba(255, 255, 255, 0.55)'
          : 'rgba(175, 200, 222, 0.58)';
        sctx.fill();
      }
    }
    requestAnimationFrame(snowLoop);
  }
  requestAnimationFrame(snowLoop);
}
