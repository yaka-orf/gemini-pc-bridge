import { join } from 'node:path';
import { expect, test } from 'vitest';
import { BridgeState } from '../src/state.js';
import { JsonStore } from '../src/store.js';
import { tempDir } from './helpers.js';

test('paused の状態が永続化される', () => {
  const file = join(tempDir('gpb-state-'), 'state.json');
  const s = new BridgeState(new JsonStore(file, { paused: false }));
  expect(s.isPaused()).toBe(false);
  s.setPaused(true);
  expect(new BridgeState(new JsonStore(file, { paused: false })).isPaused()).toBe(true);
});
