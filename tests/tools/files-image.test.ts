import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeAll, describe, expect, test } from 'vitest';
import { DeniedError, defaultDenyRules } from '../../src/security/deny.js';
import {
  detectImageMime,
  ImageTooLargeError,
  readImageFile,
  UnsupportedImageError,
} from '../../src/tools/files-image.js';
import { tempDir } from '../helpers.js';

// 1x1 transparent PNG
const PNG_1X1 = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
  'base64',
);
const JPEG_SAMPLE = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
const GIF_SAMPLE = Buffer.from('GIF89a\x01\x00\x01\x00\x00\x00\x00;', 'binary');
const WEBP_SAMPLE = Buffer.from([
  0x52, 0x49, 0x46, 0x46, 0x1a, 0x00, 0x00, 0x00,
  0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20,
]);

let root: string;
let secretDir: string;
let rules: ReturnType<typeof defaultDenyRules>;

beforeAll(() => {
  root = tempDir('gpb-img-');
  secretDir = join(root, 'secret');
  mkdirSync(secretDir);
  writeFileSync(join(root, 'sample.png'), PNG_1X1);
  writeFileSync(join(root, 'photo.jpg'), JPEG_SAMPLE);
  writeFileSync(join(root, 'anim.gif'), GIF_SAMPLE);
  writeFileSync(join(root, 'pic.webp'), WEBP_SAMPLE);
  writeFileSync(join(root, 'fake.png'), 'not actually a png', 'utf8');
  writeFileSync(join(root, 'big.png'), Buffer.concat([PNG_1X1, Buffer.alloc(5000, 0x00)]));
  writeFileSync(join(secretDir, 'hidden.png'), PNG_1X1);
  rules = defaultDenyRules(
    { home: join(root, 'home'), appData: join(root, 'ad'), localAppData: join(root, 'lad'), dataDir: join(root, 'data') },
    [secretDir],
  );
});

describe('detectImageMime', () => {
  test('PNG / JPEG / GIF / WebP のマジックバイトを判定できる', () => {
    expect(detectImageMime(PNG_1X1)).toBe('image/png');
    expect(detectImageMime(JPEG_SAMPLE)).toBe('image/jpeg');
    expect(detectImageMime(GIF_SAMPLE)).toBe('image/gif');
    expect(detectImageMime(WEBP_SAMPLE)).toBe('image/webp');
    expect(detectImageMime(Buffer.from('hello world'))).toBeNull();
  });
});

describe('readImageFile', () => {
  test('PNG / JPEG / WebP / GIF を base64 と MIME タイプ付きで読める', async () => {
    const png = await readImageFile(join(root, 'sample.png'), rules);
    expect(png.mimeType).toBe('image/png');
    expect(png.bytes).toBe(PNG_1X1.length);
    expect(png.base64).toBe(PNG_1X1.toString('base64'));

    expect((await readImageFile(join(root, 'photo.jpg'), rules)).mimeType).toBe('image/jpeg');
    expect((await readImageFile(join(root, 'anim.gif'), rules)).mimeType).toBe('image/gif');
    expect((await readImageFile(join(root, 'pic.webp'), rules)).mimeType).toBe('image/webp');
  });

  test('拡張子が .png でもマジックバイトが一致しない場合は UnsupportedImageError', async () => {
    await expect(readImageFile(join(root, 'fake.png'), rules)).rejects.toBeInstanceOf(UnsupportedImageError);
  });

  test('maxBytes を超える画像は ImageTooLargeError', async () => {
    await expect(readImageFile(join(root, 'big.png'), rules, { maxBytes: 2048 })).rejects.toBeInstanceOf(ImageTooLargeError);
  });

  test('制限対象・相対パス・UNC パスは DeniedError', async () => {
    await expect(readImageFile(join(secretDir, 'hidden.png'), rules)).rejects.toBeInstanceOf(DeniedError);
    await expect(readImageFile('sample.png', rules)).rejects.toBeInstanceOf(DeniedError);
    await expect(readImageFile('\\\\localhost\\C$\\sample.png', rules)).rejects.toBeInstanceOf(DeniedError);
  });
});
