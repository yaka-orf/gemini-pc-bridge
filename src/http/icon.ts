import type { Express, Response } from 'express';
import { deflateSync } from 'node:zlib';

/**
 * Generates the Gemini PC Bridge icon assets (SVG, PNG, ICO) without external dependencies.
 * Motif: rounded gradient tile with a crisp desktop monitor and a Gemini-style 4-point star.
 * Served only on the tailnet listener (consent and admin pages). Gemini Web does not show
 * MCP serverInfo icons (checked 2026-12-07), so the internet-facing entrance serves none.
 */

export const ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <defs>
    <linearGradient id="gpb-bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#1a73e8"/>
      <stop offset="55%" stop-color="#4f46e5"/>
      <stop offset="100%" stop-color="#0ea5e9"/>
    </linearGradient>
  </defs>
  <rect x="0" y="0" width="128" height="128" rx="28" fill="url(#gpb-bg)"/>
  <rect x="20" y="25" width="88" height="59" rx="8" fill="#ffffff"/>
  <rect x="28" y="33" width="72" height="43" rx="3" fill="#102046"/>
  <rect x="57" y="84" width="14" height="13" fill="#ffffff"/>
  <rect x="41" y="96" width="46" height="8" rx="4" fill="#ffffff"/>
  <path d="M64 38 C65.8 49.2 70.8 52.7 80 54.5 C70.8 56.3 65.8 59.8 64 71 C62.2 59.8 57.2 56.3 48 54.5 C57.2 52.7 62.2 49.2 64 38 Z" fill="#e0f2fe"/>
</svg>
`;

type RGBA = [number, number, number, number];

function inRoundedRect(x: number, y: number, x0: number, y0: number, w: number, h: number, r: number): boolean {
  if (x < x0 || x > x0 + w || y < y0 || y > y0 + h) return false;
  const cx = Math.max(x0 + r, Math.min(x, x0 + w - r));
  const cy = Math.max(y0 + r, Math.min(y, y0 + h - r));
  const dx = x - cx;
  const dy = y - cy;
  return dx * dx + dy * dy <= r * r;
}

function backgroundColor(u: number, v: number): [number, number, number] {
  const t = Math.max(0, Math.min(1, (u + v) * 0.5));
  if (t < 0.55) {
    const k = t / 0.55;
    return [
      Math.round(0x1a + (0x4f - 0x1a) * k),
      Math.round(0x73 + (0x46 - 0x73) * k),
      Math.round(0xe8 + (0xe5 - 0xe8) * k),
    ];
  }
  const k = (t - 0.55) / 0.45;
  return [
    Math.round(0x4f + (0x0e - 0x4f) * k),
    Math.round(0x46 + (0xa5 - 0x46) * k),
    Math.round(0xe5 + (0xe9 - 0xe5) * k),
  ];
}

function sampleIcon(u: number, v: number): RGBA {
  if (!inRoundedRect(u, v, 0, 0, 1, 1, 28 / 128)) {
    return [0, 0, 0, 0];
  }

  // 4-point star inside screen
  const sx = Math.abs(u - 0.5) / (16 / 128);
  const sy = Math.abs(v - 54.5 / 128) / (16.5 / 128);
  if (sx <= 1 && sy <= 1 && Math.pow(sx, 0.65) + Math.pow(sy, 0.65) <= 1) {
    return [0xe0, 0xf2, 0xfe, 255];
  }

  // Inner screen
  if (inRoundedRect(u, v, 28 / 128, 33 / 128, 72 / 128, 43 / 128, 3 / 128)) {
    return [0x10, 0x20, 0x46, 255];
  }

  // Monitor frame, stand neck, stand base
  if (
    inRoundedRect(u, v, 20 / 128, 25 / 128, 88 / 128, 59 / 128, 8 / 128) ||
    (u >= 57 / 128 && u <= 71 / 128 && v >= 84 / 128 && v <= 97 / 128) ||
    inRoundedRect(u, v, 41 / 128, 96 / 128, 46 / 128, 8 / 128, 4 / 128)
  ) {
    return [255, 255, 255, 255];
  }

  const [r, g, b] = backgroundColor(u, v);
  return [r, g, b, 255];
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type: string, data: Buffer): Buffer {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function renderPng(size: number): Buffer {
  const stride = 1 + size * 4;
  const raw = Buffer.alloc(stride * size);
  const offsets = [0.25, 0.75];

  for (let y = 0; y < size; y++) {
    const rowStart = y * stride;
    raw[rowStart] = 0; // filter type: None
    for (let x = 0; x < size; x++) {
      let r = 0;
      let g = 0;
      let b = 0;
      let a = 0;
      for (const oy of offsets) {
        for (const ox of offsets) {
          const [sr, sg, sb, sa] = sampleIcon((x + ox) / size, (y + oy) / size);
          r += sr * sa;
          g += sg * sa;
          b += sb * sa;
          a += sa;
        }
      }
      const idx = rowStart + 1 + x * 4;
      const alpha = Math.round(a / 4);
      raw[idx] = a > 0 ? Math.round(r / a) : 0;
      raw[idx + 1] = a > 0 ? Math.round(g / a) : 0;
      raw[idx + 2] = a > 0 ? Math.round(b / a) : 0;
      raw[idx + 3] = alpha;
    }
  }

  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', deflateSync(raw, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function buildIco(entries: Array<{ size: number; png: Buffer }>): Buffer {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // icon type
  header.writeUInt16LE(entries.length, 4);

  const dir = Buffer.alloc(entries.length * 16);
  let offset = 6 + dir.length;
  for (let i = 0; i < entries.length; i++) {
    const { size, png } = entries[i]!;
    const pos = i * 16;
    dir[pos] = size >= 256 ? 0 : size;
    dir[pos + 1] = size >= 256 ? 0 : size;
    dir[pos + 2] = 0; // color count
    dir[pos + 3] = 0; // reserved
    dir.writeUInt16LE(1, pos + 4); // planes
    dir.writeUInt16LE(32, pos + 6); // bits per pixel
    dir.writeUInt32LE(png.length, pos + 8);
    dir.writeUInt32LE(offset, pos + 12);
    offset += png.length;
  }

  return Buffer.concat([header, dir, ...entries.map((e) => e.png)]);
}

let cachedPng128: Buffer | undefined;
let cachedIco: Buffer | undefined;

export function getIconPng128(): Buffer {
  cachedPng128 ??= renderPng(128);
  return cachedPng128;
}

export function getFaviconIco(): Buffer {
  cachedIco ??= buildIco([
    { size: 32, png: renderPng(32) },
    { size: 128, png: getIconPng128() },
  ]);
  return cachedIco;
}

function sendIcon(res: Response, type: string, body: Buffer | string): void {
  res.set('Cache-Control', 'public, max-age=86400').set('X-Content-Type-Options', 'nosniff');
  // An SVG opened directly is a document: it may not load or run anything.
  if (type.startsWith('image/svg+xml')) res.set('Content-Security-Policy', "default-src 'none'");
  res.type(type).send(body);
}

/** GET /favicon.ico, /icon.png and /icon.svg. */
export function registerIconRoutes(app: Express): void {
  app.get('/favicon.ico', (_req, res) => sendIcon(res, 'image/x-icon', getFaviconIco()));
  app.get('/icon.png', (_req, res) => sendIcon(res, 'image/png', getIconPng128()));
  app.get('/icon.svg', (_req, res) => sendIcon(res, 'image/svg+xml; charset=utf-8', ICON_SVG));
}
