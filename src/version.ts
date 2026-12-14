import { readFileSync } from 'node:fs';

interface PackageJson {
  version?: unknown;
}

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as PackageJson;

export const BRIDGE_VERSION: string = typeof pkg.version === 'string' && pkg.version ? pkg.version : '0.0.0';
