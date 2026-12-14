import type { JsonStore } from './store.js';

export interface StateData {
  paused: boolean;
}

export const INITIAL_STATE: StateData = { paused: false };

export class BridgeState {
  constructor(private readonly store: JsonStore<StateData>) {}

  isPaused(): boolean {
    return this.store.read().paused;
  }

  setPaused(v: boolean): void {
    this.store.update((d) => {
      d.paused = v;
    });
  }
}
