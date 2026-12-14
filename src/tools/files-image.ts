import { readFile, stat } from 'node:fs/promises';
import { asAccessPolicy, type PathGuard } from '../security/access-policy.js';

export const DEFAULT_MAX_IMAGE_BYTES = 4 * 1024 * 1024;
export const MAX_IMAGE_BYTES_LIMIT = 10 * 1024 * 1024;

export type ImageMimeType = 'image/png' | 'image/jpeg' | 'image/webp' | 'image/gif';

export class UnsupportedImageError extends Error {
  constructor(path: string) {
    super(`unsupported or invalid image format (only PNG, JPEG, WebP, GIF are supported): ${path}`);
    this.name = 'UnsupportedImageError';
  }
}

export class ImageTooLargeError extends Error {
  constructor(path: string, size: number, limit: number) {
    super(`image is ${size} bytes, larger than the ${limit}-byte limit: ${path}`);
    this.name = 'ImageTooLargeError';
  }
}

export interface ReadImageFileResult {
  path: string;
  mimeType: ImageMimeType;
  bytes: number;
  base64: string;
}

/** Detects supported image MIME types from magic bytes (never trusts the file extension). */
export function detectImageMime(buf: Buffer): ImageMimeType | null {
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return 'image/png';
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return 'image/jpeg';
  }
  if (
    buf.length >= 6 &&
    buf[0] === 0x47 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x38 &&
    (buf[4] === 0x37 || buf[4] === 0x39) &&
    buf[5] === 0x61
  ) {
    return 'image/gif';
  }
  if (
    buf.length >= 12 &&
    buf[0] === 0x52 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x46 &&
    buf[8] === 0x57 &&
    buf[9] === 0x45 &&
    buf[10] === 0x42 &&
    buf[11] === 0x50
  ) {
    return 'image/webp';
  }
  return null;
}

export async function readImageFile(
  file: string,
  guard: PathGuard,
  opts: { maxBytes?: number } = {},
): Promise<ReadImageFileResult> {
  const policy = asAccessPolicy(guard);
  const full = policy.assertReadAllowed(file);
  const maxBytes = Math.min(MAX_IMAGE_BYTES_LIMIT, Math.max(1024, Math.floor(opts.maxBytes ?? DEFAULT_MAX_IMAGE_BYTES)));
  const s = await stat(full);
  if (!s.isFile()) throw new UnsupportedImageError(full);
  if (s.size > maxBytes) throw new ImageTooLargeError(full, s.size, maxBytes);
  const buf = await readFile(full);
  const mimeType = detectImageMime(buf);
  if (!mimeType) throw new UnsupportedImageError(full);
  return {
    path: full,
    mimeType,
    bytes: buf.length,
    base64: buf.toString('base64'),
  };
}
