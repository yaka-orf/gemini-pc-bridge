import { expect, test } from 'vitest';
import { decodeText } from '../../src/util/text.js';

test('UTF-8 を判別する', () => {
  expect(decodeText(Buffer.from('こんにちは'))).toEqual({ text: 'こんにちは', encoding: 'utf-8' });
});

test('BOM 付き UTF-8 を判別し、BOM は本文から除く', () => {
  const buf = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('あ')]);
  expect(decodeText(buf)).toEqual({ text: 'あ', encoding: 'utf-8-bom' });
});

test('UTF-16LE（BOM 付き）を判別する', () => {
  const buf = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('日本', 'utf16le')]);
  expect(decodeText(buf)).toEqual({ text: '日本', encoding: 'utf-16le' });
});

test('Shift_JIS を判別する', () => {
  expect(decodeText(Buffer.from([0x83, 0x65, 0x83, 0x58, 0x83, 0x67]))).toEqual({ text: 'テスト', encoding: 'shift_jis' });
});

test('NUL を含むものはバイナリとして null', () => {
  expect(decodeText(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x00]))).toBeNull();
});

test('空のファイルは空文字の UTF-8', () => {
  expect(decodeText(Buffer.alloc(0))).toEqual({ text: '', encoding: 'utf-8' });
});
