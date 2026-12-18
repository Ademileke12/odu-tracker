/* Minimal zero-dependency QR Code SVG generator (Byte mode, ECC Level L, V1-V4)
 * Supports URLs up to 78 UTF-8 bytes (e.g. http://192.168.0.105/?code=tRt4r49ybdj).
 * 100% offline — no external CDN or image service needed. */
(function (global) {
  "use strict";
  const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
  for (let i = 0, x = 1; i < 255; i++) {
    EXP[i] = x; LOG[x] = i;
    x = (x << 1) ^ (x & 128 ? 0x11d : 0);
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];

  function gfMul(a, b) { return a && b ? EXP[LOG[a] + LOG[b]] : 0; }
  function rsGen(deg) {
    let p = [1];
    for (let i = 0; i < deg; i++) {
      const nxt = new Array(p.length + 1).fill(0);
      for (let j = 0; j < p.length; j++) {
        nxt[j] ^= p[j];
        nxt[j + 1] ^= gfMul(p[j], EXP[i]);
      }
      p = nxt;
    }
    return p;
  }
  function rsEncode(data, ecLen) {
    const gen = rsGen(ecLen);
    const out = new Uint8Array(data.length + ecLen);
    out.set(data);
    for (let i = 0; i < data.length; i++) {
      const f = out[i];
      if (!f) continue;
      for (let j = 0; j < gen.length; j++) out[i + j] ^= gfMul(gen[j], f);
    }
    return out.slice(data.length);
  }

  // Version 1..4 ECC-L specs: [size, dataBytes, ecBytes, alignPos]
  const SPECS = [
    null,
    [21, 19, 7, []],
    [25, 34, 10, [6, 18]],
    [29, 55, 15, [6, 22]],
    [33, 80, 20, [6, 26]],
  ];

  function encodeMatrix(text) {
    const bytes = new TextEncoder().encode(String(text || ""));
    let ver = 1;
    while (ver <= 4 && bytes.length + 2 > SPECS[ver][1]) ver++;
    if (ver > 4) ver = 4;
    const [N, dataLen, ecLen, align] = SPECS[ver];
    const maxBytes = dataLen - 2;
    const payload = bytes.slice(0, maxBytes);

    // Bit buffer: 0100 (byte mode) + 8-bit len + payload + terminator + pad
    const bits = [];
    const push = (v, n) => { for (let i = n - 1; i >= 0; i--) bits.push((v >> i) & 1); };
    push(0b0100, 4);
    push(payload.length, 8);
    for (const b of payload) push(b, 8);
    push(0, Math.min(4, dataLen * 8 - bits.length));
    while (bits.length % 8) bits.push(0);
    const cw = new Uint8Array(dataLen);
    for (let i = 0; i < bits.length / 8; i++) {
      let v = 0;
      for (let j = 0; j < 8; j++) v = (v << 1) | bits[i * 8 + j];
      cw[i] = v;
    }
    for (let i = bits.length / 8, p = 0; i < dataLen; i++, p ^= 1) cw[i] = p ? 0x11 : 0xec;

    const ec = rsEncode(cw, ecLen);
    const full = new Uint8Array(dataLen + ecLen);
    full.set(cw); full.set(ec, dataLen);

    // Grid: -1 = empty, 0 = white, 1 = black; res = reserved mask
    const g = Array.from({ length: N }, () => new Int8Array(N).fill(-1));
    const res = Array.from({ length: N }, () => new Uint8Array(N));
    const set = (r, c, v) => { if (r >= 0 && r < N && c >= 0 && c < N) { g[r][c] = v ? 1 : 0; res[r][c] = 1; } };

    // Finder patterns + separators
    const finder = (r0, c0) => {
      for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
        const inside = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dark = inside && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        set(r0 + dr, c0 + dc, dark ? 1 : 0);
      }
    };
    finder(0, 0); finder(0, N - 7); finder(N - 7, 0);

    // Alignment patterns
    for (const ar of align) for (const ac of align) {
      if (res[ar][ac]) continue;
      for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) {
        const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
        set(ar + dr, ac + dc, dark ? 1 : 0);
      }
    }

    // Timing patterns
    for (let i = 8; i < N - 8; i++) {
      if (!res[6][i]) set(6, i, (i & 1) === 0 ? 1 : 0);
      if (!res[i][6]) set(i, 6, (i & 1) === 0 ? 1 : 0);
    }

    // Dark module + reserve format info
    set(4 * ver + 9, 8, 1);
    for (let i = 0; i < 9; i++) {
      if (!res[8][i]) res[8][i] = 1;
      if (!res[i][8]) res[i][8] = 1;
    }
    for (let i = 0; i < 8; i++) {
      if (!res[8][N - 1 - i]) res[8][N - 1 - i] = 1;
      if (!res[N - 1 - i][8]) res[N - 1 - i][8] = 1;
    }

    // Place data bits in zigzag
    let bi = 0;
    const totalBits = full.length * 8;
    for (let col = N - 1; col > 0; col -= 2) {
      if (col === 6) col--;
      const up = ((col > 6 ? col - 1 : col) >> 1) % 2 === ((N - 2) >> 1) % 2;
      for (let i = 0; i < N; i++) {
        const r = up ? N - 1 - i : i;
        for (let dc = 0; dc < 2; dc++) {
          const c = col - dc;
          if (res[r][c]) continue;
          const bit = bi < totalBits ? (full[bi >> 3] >> (7 - (bi & 7))) & 1 : 0;
          bi++;
          // Apply mask 0: (r + c) % 2 === 0
          g[r][c] = bit ^ (((r + c) & 1) === 0 ? 1 : 0);
        }
      }
    }

    // Format string for ECC-L (01) + Mask 0 (000) -> 111011111000100 (0x77C4)
    const fmt = 0x77c4;
    const fbit = i => (fmt >> (14 - i)) & 1;
    const coords1 = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
    const coords2 = [[N-1,8],[N-2,8],[N-3,8],[N-4,8],[N-5,8],[N-6,8],[N-7,8],[8,N-8],[8,N-7],[8,N-6],[8,N-5],[8,N-4],[8,N-3],[8,N-2],[8,N-1]];
    for (let i = 0; i < 15; i++) {
      g[coords1[i][0]][coords1[i][1]] = fbit(i);
      g[coords2[i][0]][coords2[i][1]] = fbit(i);
    }
    return g;
  }

  global.oduQrSvg = function (text, size) {
    const m = encodeMatrix(text);
    const N = m.length, q = 3, dim = N + q * 2, px = size || 180;
    let d = "";
    for (let r = 0; r < N; r++) {
      for (let c = 0; c < N; c++) {
        if (m[r][c] === 1) d += `M${c + q},${r + q}h1v1h-1z`;
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="#ffffff" rx="2"/><path d="${d}" fill="#0f172a"/></svg>`;
  };
})(window);
