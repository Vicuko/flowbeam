#!/usr/bin/env node
/**
 * Pure Node 22+ RGBA PNG Icon Generator for FlowBeam Chrome Extension.
 *
 * Uses only built-in `node:zlib` (deflateSync) and `node:fs` — zero external npm packages.
 * Renders crisp cyan/indigo beam-prism icons at exact 16x16, 48x48, and 128x128 pixel dimensions.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const ICONS_DIR = path.join(REPO_ROOT, 'packages/extension/icons');

const ICON_SIZES = [16, 48, 128];

// Precompute IEEE 802.3 CRC32 lookup table for PNG chunk integrity.
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(typeAscii, dataBuf) {
  const typeBuf = Buffer.from(typeAscii, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(dataBuf.length, 0);

  const crcInput = Buffer.concat([typeBuf, dataBuf]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);

  return Buffer.concat([lenBuf, typeBuf, dataBuf, crcBuf]);
}

/**
 * Encodes an RGBA pixel buffer (width * height * 4 bytes) into a valid 8-bit RGBA PNG.
 */
export function encodeRgbaPng(width, height, rgba) {
  if (rgba.length !== width * height * 4) {
    throw new Error(`Expected ${width * height * 4} RGBA bytes, got ${rgba.length}`);
  }

  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth: 8 bits per channel
  ihdr[9] = 6; // color type: 6 (RGBA truecolor with alpha)
  ihdr[10] = 0; // compression method: deflate
  ihdr[11] = 0; // filter method: standard adaptive
  ihdr[12] = 0; // interlace method: none

  const stride = width * 4;
  const rawScanlines = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (stride + 1);
    rawScanlines[rowStart] = 0; // Filter type 0 (None)
    rgba.copy(rawScanlines, rowStart + 1, y * stride, (y + 1) * stride);
  }

  const compressed = zlib.deflateSync(rawScanlines, { level: 9 });

  return Buffer.concat([
    signature,
    makeChunk('IHDR', ihdr),
    makeChunk('IDAT', compressed),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function lerp(a, b, t) {
  return a + (b - a) * t;
}

function smoothstep(edge0, edge1, x) {
  const t = clamp01((x - edge0) / (edge1 - edge0));
  return t * t * (3 - 2 * t);
}

// Signed distance to a rounded box centered at (0, 0) with half-extents (hx, hy) and corner radius r.
function sdRoundedBox(px, py, hx, hy, r) {
  const qx = Math.abs(px) - hx + r;
  const qy = Math.abs(py) - hy + r;
  const outDist = Math.hypot(Math.max(qx, 0), Math.max(qy, 0));
  const inDist = Math.min(Math.max(qx, qy), 0);
  return outDist + inDist - r;
}

// Distance from point P to segment AB in normalized [-1, 1] coordinates.
function distToSegment(px, py, ax, ay, bx, by) {
  const vx = bx - ax;
  const vy = by - ay;
  const wx = px - ax;
  const wy = py - ay;
  const lenSq = vx * vx + vy * vy;
  const t = lenSq === 0 ? 0 : clamp01((wx * vx + wy * vy) / lenSq);
  return Math.hypot(px - (ax + t * vx), py - (ay + t * vy));
}

/**
 * Renders the FlowBeam emblem at `size x size` using 2x2 supersampled SDF rendering
 * for crisp anti-aliased edges even at 16x16.
 */
function renderBeamIcon(size) {
  const buf = Buffer.alloc(size * size * 4);
  const aa = 1.6 / size;

  const sampleSubpixel = (nx, ny) => {
    // Outer rounded squircle container
    const boxDist = sdRoundedBox(nx, ny, 0.86, 0.86, 0.24);
    if (boxDist > aa) {
      return [0, 0, 0, 0];
    }
    const alpha = 1 - smoothstep(-aa, aa, boxDist);

    // Deep indigo -> electric slate diagonal background gradient
    const diag = clamp01((nx + ny + 1.72) / 3.44);
    let r = lerp(15, 34, diag);
    let g = lerp(19, 32, diag);
    let b = lerp(48, 94, diag);

    // Ambient cyan radial glow around beam core
    const coreDist = Math.hypot(nx - 0.05, ny + 0.02);
    const glow = Math.exp(-coreDist * coreDist * 3.4);
    r = lerp(r, 38, glow * 0.45);
    g = lerp(g, 198, glow * 0.45);
    b = lerp(b, 248, glow * 0.55);

    // Subtle inner border highlight
    const rim = 1 - smoothstep(0, aa * 2.2, Math.abs(boxDist + 0.03));
    r = lerp(r, 110, rim * 0.32);
    g = lerp(g, 231, rim * 0.35);
    b = lerp(b, 255, rim * 0.42);

    // Prism node on the left + 3 diverging beam rays to the right (Flow -> Remote Beam motif)
    const rayTop = distToSegment(nx, ny, -0.34, 0.0, 0.48, -0.38);
    const rayMid = distToSegment(nx, ny, -0.44, 0.0, 0.52, 0.0);
    const rayBot = distToSegment(nx, ny, -0.34, 0.0, 0.48, 0.38);

    const strokeHalf = size <= 16 ? 0.115 : 0.082;
    const minRay = Math.min(rayTop, rayMid * 0.92, rayBot);
    const rayMask = 1 - smoothstep(strokeHalf - aa, strokeHalf + aa, minRay);

    // Source prism diamond at (-0.36, 0)
    const prismDist = (Math.abs(nx + 0.36) + Math.abs(ny)) * 0.7071 - (size <= 16 ? 0.2 : 0.175);
    const prismMask = 1 - smoothstep(-aa, aa, prismDist);

    // Combine beam color (indigo-cyan -> bright white-cyan core)
    const beamT = clamp01((nx + 0.5) / 1.05);
    const beamR = lerp(129, 56, beamT);
    const beamG = lerp(140, 238, beamT);
    const beamB = lerp(248, 255, beamT);

    const combinedBeam = clamp01(Math.max(rayMask, prismMask));
    r = lerp(r, beamR, combinedBeam);
    g = lerp(g, beamG, combinedBeam);
    b = lerp(b, beamB, combinedBeam);

    // Crisp white specular core inside prism & central beam
    const coreMask = Math.max(
      1 - smoothstep(-aa, aa, prismDist + 0.065),
      (1 - smoothstep(strokeHalf * 0.32 - aa, strokeHalf * 0.32 + aa, rayMid)) * 0.85
    );
    r = lerp(r, 255, coreMask);
    g = lerp(g, 255, coreMask);
    b = lerp(b, 255, coreMask);

    return [r, g, b, alpha * 255];
  };

  // 2x2 supersampling per pixel
  const offsets = [-0.25, 0.25];
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      let accR = 0;
      let accG = 0;
      let accB = 0;
      let accA = 0;
      for (const oy of offsets) {
        for (const ox of offsets) {
          const nx = ((x + 0.5 + ox) / size) * 2 - 1;
          const ny = ((y + 0.5 + oy) / size) * 2 - 1;
          const [sr, sg, sb, sa] = sampleSubpixel(nx, ny);
          accR += sr;
          accG += sg;
          accB += sb;
          accA += sa;
        }
      }
      const idx = (y * size + x) * 4;
      buf[idx] = Math.round(accR / 4);
      buf[idx + 1] = Math.round(accG / 4);
      buf[idx + 2] = Math.round(accB / 4);
      buf[idx + 3] = Math.round(accA / 4);
    }
  }

  return encodeRgbaPng(size, size, buf);
}

export function generateAllIcons(targetDir = ICONS_DIR) {
  fs.mkdirSync(targetDir, { recursive: true });
  const generated = [];
  for (const size of ICON_SIZES) {
    const png = renderBeamIcon(size);
    const outPath = path.join(targetDir, `icon-${size}.png`);
    fs.writeFileSync(outPath, png);
    generated.push({ size, path: outPath, bytes: png.length });
  }
  return generated;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const results = generateAllIcons();
  for (const item of results) {
    const rel = path.relative(REPO_ROOT, item.path);
    console.log(`[ICONS OK] Wrote ${rel} (${item.size}x${item.size} RGBA PNG, ${item.bytes} bytes)`);
  }
}
