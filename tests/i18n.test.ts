import { describe, expect, test } from 'vitest';
import { detectCliLocale, en, ja, t } from '../src/i18n/index.js';
import { BRIDGE_VERSION } from '../src/version.js';

describe('i18n', () => {
  test('en と ja のキー集合が完全に一致し、すべての値が空でない', () => {
    const enKeys = Object.keys(en).sort();
    const jaKeys = Object.keys(ja).sort();
    expect(enKeys).toEqual(jaKeys);
    for (const k of enKeys) {
      expect(en[k as keyof typeof en].length, `en.${k}`).toBeGreaterThan(0);
      expect(ja[k as keyof typeof ja].length, `ja.${k}`).toBeGreaterThan(0);
    }
  });

  test('t() が {key} パラメータ補間を正しく展開する', () => {
    expect(t('ja', 'audit.heading', { prefix: '', limit: 50 })).toBe('最近の操作（最大 50 件）');
    expect(t('ja', 'audit.heading', { prefix: t('ja', 'audit.headingErrorsPrefix'), limit: 100 })).toBe(
      '最近の操作（エラーのみ / 最大 100 件）',
    );
    expect(t('en', 'audit.heading', { prefix: '', limit: 50 })).toBe('Recent Activity (up to 50)');
    expect(t('en', 'jobs.detail.title', { id: 'job-1' })).toBe('Job job-1');
    expect(t('ja', 'cli.listenEndpoint', { port: 18443, state: t('ja', 'cli.runningParen') })).toBe('127.0.0.1:18443 (起動中)');
    expect(t('ja', 'cli.listenEndpoint', { port: 18444, state: t('ja', 'cli.stoppedParen') })).toBe('127.0.0.1:18444 (停止中)');
  });

  test('detectCliLocale が環境変数（ja / en）および未設定時フォールバックを正しく判定する', () => {
    expect(detectCliLocale({ LANG: 'ja_JP.UTF-8' }, 'en-US')).toBe('ja');
    expect(detectCliLocale({ LC_ALL: 'ja-JP' }, 'en-US')).toBe('ja');
    expect(detectCliLocale({ LANG: 'en_US.UTF-8' }, 'ja-JP')).toBe('en');
    expect(detectCliLocale({ LC_MESSAGES: 'en_GB.UTF-8' }, 'ja-JP')).toBe('en');
    expect(detectCliLocale({}, 'ja-JP')).toBe('ja');
    expect(detectCliLocale({}, 'en-US')).toBe('en');
    expect(detectCliLocale({}, '')).toBe('en');
  });

  test('BRIDGE_VERSION が package.json から semver 文字列として読み込まれる', () => {
    expect(BRIDGE_VERSION).toMatch(/^\d+\.\d+\.\d+/);
  });
});
