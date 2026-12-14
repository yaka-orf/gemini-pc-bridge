import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import type { BridgeConfigV2 } from '../../src/config.js';
import { AccessPolicy } from '../../src/security/access-policy.js';
import { defaultDenyRules } from '../../src/security/deny.js';
import { discoverSkills, parseSkillFrontmatter, resolveSkillRoots, SkillCatalog } from '../../src/tools/skills.js';
import { makeConfigV2, tempDir } from '../helpers.js';

function writeSkill(dir: string, content: string): string {
  mkdirSync(dir, { recursive: true });
  const file = join(dir, 'SKILL.md');
  writeFileSync(file, content, 'utf8');
  return file;
}

describe('parseSkillFrontmatter', () => {
  test('単一行と引用符付き、BOM 付きの frontmatter をパースできる', () => {
    const raw = '\uFEFF---\nname: "my-skill"\ndescription: \'Use when testing\'\n---\n# Body\n';
    expect(parseSkillFrontmatter(raw)).toEqual({ name: 'my-skill', description: 'Use when testing' });
  });

  test('複数行 YAML (folded / literal) の description をパースできる', () => {
    const raw = '---\nname: multi\ndescription: >\n  Line one\n  line two\nversion: 1.0.0\n---\nBody';
    expect(parseSkillFrontmatter(raw)).toEqual({ name: 'multi', description: 'Line one line two' });
  });

  test('chomping indicator 付き YAML ブロック (>- / |- / >+ / |+) をパースできる', () => {
    const folded = '---\nname: egm-brainstorm\ndescription: >-\n  First line\n  second line\n---\nBody';
    expect(parseSkillFrontmatter(folded)).toEqual({ name: 'egm-brainstorm', description: 'First line second line' });

    const literal = '---\nname: lit-skill\ndescription: |-\n  Line A\n\n  Line B\n---\nBody';
    expect(parseSkillFrontmatter(literal)).toEqual({ name: 'lit-skill', description: 'Line A\n\nLine B' });
  });

  test('frontmatter がない場合は空オブジェクトを返す', () => {
    expect(parseSkillFrontmatter('# Just Markdown\n')).toEqual({});
  });
});

describe('discoverSkills', () => {
  test('direct と plugins のレイアウトを走査し、重複排除・除外ディレクトリ・読み取り制限を適用する', () => {
    const root = tempDir('gpb-skills-');
    const geminiSkills = join(root, 'gemini-skills');
    const pluginsDir = join(root, 'plugins');
    const claudeSkills = join(root, 'claude-skills');
    const deniedDir = join(claudeSkills, 'blocked-skill');

    writeSkill(join(geminiSkills, 'alpha'), '---\nname: alpha\ndescription: From gemini\n---\n');
    writeSkill(join(pluginsDir, 'superpowers', 'skills', 'tdd'), '---\nname: tdd\ndescription: Test driven\n---\n');
    writeSkill(join(claudeSkills, 'alpha'), '---\nname: alpha\ndescription: Shadowed\n---\n');
    writeSkill(join(claudeSkills, 'beta'), '---\nname: beta\ndescription: From claude\n---\n');
    writeSkill(join(claudeSkills, '.hidden'), '---\nname: hidden\ndescription: Skip dot\n---\n');
    writeSkill(join(claudeSkills, 'synced', 'nested'), '---\nname: synced\ndescription: Skip synced\n---\n');
    writeSkill(deniedDir, '---\nname: blocked\ndescription: Secret\n---\n');

    const deny = defaultDenyRules({ home: join(root, 'h'), appData: join(root, 'a'), localAppData: join(root, 'l'), dataDir: root }, [deniedDir]);
    const found = discoverSkills(
      [
        { dir: geminiSkills, source: 'gemini-skills', layout: 'direct' },
        { dir: pluginsDir, source: 'gemini-plugins', layout: 'plugins' },
        { dir: claudeSkills, source: 'claude-skills', layout: 'direct' },
      ],
      deny,
    );

    expect(found.map((s) => s.name)).toEqual(['alpha', 'beta', 'tdd']);
    expect(found.find((s) => s.name === 'alpha')).toMatchObject({ description: 'From gemini', source: 'gemini-skills' });
    expect(found.find((s) => s.name === 'tdd')).toMatchObject({ source: 'plugin:superpowers' });
  });
});

describe('SkillCatalog', () => {
  test('query と limit で絞り込め、TTL 経過後に再スキャンされる', () => {
    const root = tempDir('gpb-catalog-');
    const dir = join(root, 'skills');
    writeSkill(join(dir, 'sentinel-tester-development'), '---\nname: sentinel-tester-development\ndescription: Sentinel EA dev\n---\n');
    writeSkill(join(dir, 'rust-windows-dev-setup'), '---\nname: rust-windows-dev-setup\ndescription: Rust on Windows\n---\n');

    let clock = 1_000_000;
    const deny = defaultDenyRules({ home: root, appData: root, localAppData: root, dataDir: root }, []);
    const catalog = new SkillCatalog(() => [{ dir, source: 'claude-skills', layout: 'direct' }], deny, 30_000, () => clock);

    const r1 = catalog.list({ query: 'sentinel ea' });
    expect(r1.total).toBe(2);
    expect(r1.matched).toBe(1);
    expect(r1.skills[0]!.name).toBe('sentinel-tester-development');

    // TTL 内はキャッシュを返す
    writeSkill(join(dir, 'nemesis-tester-development'), '---\nname: nemesis-tester-development\ndescription: Nemesis EA dev\n---\n');
    expect(catalog.list({}).total).toBe(2);

    // TTL 経過後は新しいスキルが見える
    clock += 31_000;
    expect(catalog.list({ limit: 2 }).total).toBe(3);
    expect(catalog.list({ limit: 2 }).skills).toHaveLength(2);
  });

  test('featuredDevSkills はワークスペース一致スキルと -development サフィックスのみを返す（CURATED_DEV_SKILLS 削除後）', () => {
    const root = tempDir('gpb-featured-');
    const dir = join(root, 'skills');
    writeSkill(join(dir, 'sentinel-tester-development'), '---\nname: sentinel-tester-development\ndescription: Sentinel\n---\n');
    writeSkill(join(dir, 'rust-windows-dev-setup'), '---\nname: rust-windows-dev-setup\ndescription: Rust\n---\n');
    writeSkill(join(dir, 'react-app-development'), '---\nname: react-app-development\ndescription: React\n---\n');
    writeSkill(join(dir, 'japan-weather-forecast'), '---\nname: japan-weather-forecast\ndescription: Weather\n---\n');

    const deny = defaultDenyRules({ home: root, appData: root, localAppData: root, dataDir: root }, []);
    const catalog = new SkillCatalog(() => [{ dir, source: 'claude-skills', layout: 'direct' }], deny);
    const featured = catalog.featuredDevSkills([{ name: 'sentinel_tester', path: 'D:\\DEV\\sentinel_tester' }]);
    expect(featured.map((s) => s.name)).toEqual(['sentinel-tester-development', 'react-app-development']);
  });

  test('workspace-only 時はワークスペース配下と features.skillDirs のみ走査し、設定参照変更でキャッシュを無効化する', () => {
    const root = tempDir('gpb-ws-skills-');
    const home = join(root, 'home');
    const ws1 = join(root, 'ws1');
    const ws2 = join(root, 'ws2');
    writeSkill(join(home, '.claude', 'skills', 'global-only'), '---\nname: global-only\ndescription: Global\n---\n');
    writeSkill(join(ws1, '.claude', 'skills', 'ws1-skill'), '---\nname: ws1-skill\ndescription: WS1\n---\n');
    writeSkill(join(ws2, 'skills', 'ws2-skill'), '---\nname: ws2-skill\ndescription: WS2\n---\n');

    const env = { home, appData: join(root, 'a'), localAppData: join(root, 'l'), dataDir: join(root, 'data') };
    let cfg: BridgeConfigV2 = makeConfigV2(env.dataDir, {
      security: { accessMode: 'workspace-only', toolProfile: 'files-only', disabledTools: [], extraDeniedPaths: [], extraDeniedPatterns: [] },
      workspaces: [{ name: 'ws1', path: ws1 }],
    });
    const policy = new AccessPolicy(() => cfg, env);
    let clock = 1_000_000;
    const catalog = new SkillCatalog(() => resolveSkillRoots(cfg, home), policy, 30_000, () => clock);

    // global-only は含まれず ws1-skill のみ
    expect(catalog.list({}).skills.map((s) => s.name)).toEqual(['ws1-skill']);

    // TTL 内でも設定オブジェクト参照が変われば即座に再スキャンされる
    cfg = { ...cfg, workspaces: [{ name: 'ws1', path: ws1 }, { name: 'ws2', path: ws2 }] };
    clock += 1000;
    expect(catalog.list({}).skills.map((s) => s.name)).toEqual(['ws1-skill', 'ws2-skill']);
  });
});
