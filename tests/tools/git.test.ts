import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeAll, describe, expect, test } from 'vitest';
import { AccessPolicy } from '../../src/security/access-policy.js';
import { DeniedError, defaultDenyRules } from '../../src/security/deny.js';
import { gitInspect } from '../../src/tools/git.js';
import { makeConfigV2, tempDir } from '../helpers.js';

let repo: string;
let rules: ReturnType<typeof defaultDenyRules>;

function git(cwd: string, ...args: string[]) {
  execFileSync('git', args, { cwd, windowsHide: true, stdio: 'pipe' });
}

beforeAll(() => {
  const root = tempDir('gpb-git-');
  repo = join(root, 'repo');
  mkdirSync(repo);
  git(repo, 'init');
  writeFileSync(join(repo, 'a.txt'), 'first\n', 'utf8');
  writeFileSync(join(repo, 'big.txt'), 'x'.repeat(3000) + '\n', 'utf8');
  git(repo, 'add', 'a.txt', 'big.txt');
  git(repo, '-c', 'user.name=test', '-c', 'user.email=test@example.com', 'commit', '-m', 'init');

  writeFileSync(join(repo, 'a.txt'), 'first\nsecond\n', 'utf8');
  git(repo, 'add', 'a.txt');
  writeFileSync(join(repo, 'a.txt'), 'first\nsecond\nthird\n', 'utf8');
  writeFileSync(join(repo, 'untracked.txt'), 'u\n', 'utf8');

  const secret = join(root, 'secret');
  mkdirSync(secret);
  rules = defaultDenyRules(
    { home: join(root, 'home'), appData: join(root, 'ad'), localAppData: join(root, 'lad'), dataDir: join(root, 'data') },
    [secret],
  );
});

describe('gitInspect', () => {
  test('status / diff / log / branch / show を取得できる', async () => {
    const st = await gitInspect({ path: repo, action: 'status' }, rules);
    expect(st.exitCode).toBe(0);
    expect(st.stdout).toContain('a.txt');
    expect(st.stdout).toContain('untracked.txt');

    const unstaged = await gitInspect({ path: repo, action: 'diff' }, rules);
    expect(unstaged.stdout).toContain('+third');
    expect(unstaged.stdout).not.toContain('+second');

    const staged = await gitInspect({ path: repo, action: 'diff', staged: true }, rules);
    expect(staged.stdout).toContain('+second');

    const stat = await gitInspect({ path: repo, action: 'diff', stat: true }, rules);
    expect(stat.stdout).toContain('a.txt');

    const log = await gitInspect({ path: repo, action: 'log', limit: 1 }, rules);
    expect(log.stdout).toContain('init');

    const branch = await gitInspect({ path: repo, action: 'branch' }, rules);
    expect(branch.exitCode).toBe(0);

    const show = await gitInspect({ path: repo, action: 'show', ref: 'HEAD', stat: true }, rules);
    expect(show.stdout).toContain('init');
  });

  test('ref の先頭ハイフン（フラグインジェクション）を拒否する', async () => {
    await expect(gitInspect({ path: repo, action: 'log', ref: '--exec=calc' }, rules)).rejects.toThrow(/invalid git ref/);
  });

  test('制限対象パス・UNC・相対パス・.env への paths 指定は DeniedError', async () => {
    await expect(gitInspect({ path: '\\\\127.0.0.1\\C$\\gpb-nonexistent', action: 'status' }, rules)).rejects.toBeInstanceOf(DeniedError);
    await expect(gitInspect({ path: '.', action: 'status' }, rules)).rejects.toBeInstanceOf(DeniedError);
    await expect(gitInspect({ path: repo, action: 'diff', paths: ['.env'] }, rules)).rejects.toBeInstanceOf(DeniedError);
  });

  test('maxOutputChars を超えると truncated: true で切り詰める', async () => {
    const r = await gitInspect({ path: repo, action: 'show', ref: 'HEAD', maxOutputChars: 1000 }, rules);
    expect(r.truncated).toBe(true);
    expect(r.stdout.length).toBeLessThanOrEqual(1000);
  });

  test('timeoutMs は全体デッドラインとして動作し、超短時間では action 名付きのタイムアウトエラーになる', async () => {
    await expect(gitInspect({ path: repo, action: 'log', timeoutMs: 1 }, rules)).rejects.toThrow(/git log timed out/i);
  });
});

describe('gitInspect は読み取り制限の対象ファイルの中身を返さない', () => {
  let srepo: string;
  let srules: ReturnType<typeof defaultDenyRules>;
  let envBlob: string;

  beforeAll(() => {
    const root = tempDir('gpb-git-secret-');
    srepo = join(root, 'repo');
    mkdirSync(join(srepo, 'sub'), { recursive: true });
    mkdirSync(join(srepo, 'private'));
    git(srepo, 'init');
    writeFileSync(join(srepo, '.env'), 'API_KEY=committed-secret\n', 'utf8');
    writeFileSync(join(srepo, 'sub', '.env.local'), 'TOKEN=sub-secret\n', 'utf8');
    writeFileSync(join(srepo, 'private', 'note.txt'), 'private-committed\n', 'utf8');
    writeFileSync(join(srepo, 'a.txt'), 'visible-1\n', 'utf8');
    git(srepo, 'add', '.');
    git(srepo, '-c', 'user.name=test', '-c', 'user.email=test@example.com', 'commit', '-m', 'init');
    envBlob = execFileSync('git', ['rev-parse', 'HEAD:.env'], { cwd: srepo, encoding: 'utf8' }).trim();

    writeFileSync(join(srepo, '.env'), 'API_KEY=staged-secret\n', 'utf8');
    git(srepo, 'add', '.env');
    writeFileSync(join(srepo, '.env'), 'API_KEY=worktree-secret\n', 'utf8');
    writeFileSync(join(srepo, 'private', 'note.txt'), 'private-worktree\n', 'utf8');
    writeFileSync(join(srepo, 'a.txt'), 'visible-2\n', 'utf8');

    srules = defaultDenyRules(
      { home: join(root, 'home'), appData: join(root, 'ad'), localAppData: join(root, 'lad'), dataDir: join(root, 'data') },
      [join(srepo, 'private')],
    );
  });

  test.each(['HEAD:.env', ':.env', ':0:.env', 'HEAD~0:sub/.env.local', 'HEAD:private/note.txt'])(
    'show の ref %s は DeniedError',
    async (ref) => {
      await expect(gitInspect({ path: srepo, action: 'show', ref }, srules)).rejects.toBeInstanceOf(DeniedError);
    },
  );

  test('サブフォルダーから開いても、ref のパスはリポジトリのルートから判定する', async () => {
    await expect(gitInspect({ path: join(srepo, 'sub'), action: 'show', ref: 'HEAD:private/note.txt' }, srules)).rejects.toBeInstanceOf(
      DeniedError,
    );
  });

  test('ブロブの ID を直接 show に渡すと拒否する', async () => {
    await expect(gitInspect({ path: srepo, action: 'show', ref: envBlob }, srules)).rejects.toThrow(/blob/);
  });

  test('許可されたファイルは rev:path で読める', async () => {
    const r = await gitInspect({ path: srepo, action: 'show', ref: 'HEAD:a.txt' }, srules);
    expect(r.stdout).toContain('visible-1');
  });

  test('パス指定なしの diff は、制限対象のファイルを除いて返す', async () => {
    const r = await gitInspect({ path: srepo, action: 'diff' }, srules);
    expect(r.stdout).toContain('visible-2');
    expect(r.stdout).not.toContain('secret');
    expect(r.stdout).not.toContain('private-');
  });

  test('diff --cached / diff --stat / ref 付き diff も制限対象を含まない', async () => {
    const staged = await gitInspect({ path: srepo, action: 'diff', staged: true }, srules);
    expect(staged.stdout).not.toContain('secret');
    const stat = await gitInspect({ path: srepo, action: 'diff', stat: true }, srules);
    expect(stat.stdout).toContain('a.txt');
    expect(stat.stdout).not.toContain('.env');
    expect(stat.stdout).not.toContain('note.txt');
    const vsHead = await gitInspect({ path: srepo, action: 'diff', ref: 'HEAD' }, srules);
    expect(vsHead.stdout).toContain('visible-2');
    expect(vsHead.stdout).not.toContain('secret');
  });

  test('コミットの show は、制限対象のファイルの差分を含まない', async () => {
    const r = await gitInspect({ path: srepo, action: 'show', ref: 'HEAD' }, srules);
    expect(r.stdout).toContain('visible-1');
    expect(r.stdout).not.toContain('secret');
    expect(r.stdout).not.toContain('private-');
  });
});

describe('gitInspect はリポジトリの設定にあるコマンドを実行しない', () => {
  test('フィルター（clean / process / required）を設定したリポジトリでも、status・diff でそのコマンドが走らない', async () => {
    const root = tempDir('gpb-git-filter-');
    const r = join(root, 'repo');
    mkdirSync(r);
    git(r, 'init');
    writeFileSync(join(r, 'a.txt'), 'one\n', 'utf8');
    git(r, 'add', 'a.txt');
    git(r, '-c', 'user.name=test', '-c', 'user.email=test@example.com', 'commit', '-m', 'init');
    const probe = join(root, 'probe.js');
    const marker = join(root, 'marker.txt');
    writeFileSync(probe, `require('fs').writeFileSync(${JSON.stringify(marker)}, 'ran'); process.stdin.pipe(process.stdout);\n`, 'utf8');
    const cmd = `node "${probe.replace(/\\/g, '/')}"`;
    writeFileSync(join(r, '.gitattributes'), '* filter=pro.be\n', 'utf8');
    git(r, 'config', 'filter.pro.be.clean', cmd);
    git(r, 'config', 'filter.pro.be.process', cmd);
    git(r, 'config', 'filter.pro.be.required', 'true');
    writeFileSync(join(r, 'a.txt'), 'one\ntwo\n', 'utf8');

    const st = await gitInspect({ path: r, action: 'status' }, rules);
    const diff = await gitInspect({ path: r, action: 'diff' }, rules);

    expect(existsSync(marker)).toBe(false);
    expect(st.exitCode).toBe(0);
    expect(st.stdout).toContain('a.txt');
    expect(diff.exitCode).toBe(0);
    expect(diff.stdout).toContain('+two');
  });

  test('作業フォルダーを持たない bare リポジトリは開かない（偽のリポジトリの設定を読ませない）', async () => {
    const root = tempDir('gpb-git-bare-');
    const bare = join(root, 'fake.git');
    execFileSync('git', ['clone', '--bare', repo, bare], { windowsHide: true, stdio: 'pipe' });

    const log = await gitInspect({ path: bare, action: 'log', limit: 1 }, rules);

    expect(log.exitCode).not.toBe(0);
    expect(log.stdout).toBe('');
    expect(log.stderr).toContain('safe.bareRepository');
  });
});

describe('gitInspect と workspace-only 親リポジトリ越境防止', () => {
  test('親 Git リポジトリのサブディレクトリをワークスペースとした場合、全 5 アクションと paths/ref 越境を拒否する', async () => {
    const root = tempDir('gpb-git-ws-');
    const parentRepo = join(root, 'parent-repo');
    const subWs = join(parentRepo, 'packages', 'sub');
    mkdirSync(subWs, { recursive: true });
    git(parentRepo, 'init');
    writeFileSync(join(parentRepo, 'root-secret.txt'), 'parent-only\n', 'utf8');
    writeFileSync(join(subWs, 'sub.txt'), 'sub-content\n', 'utf8');
    git(parentRepo, 'add', '.');
    git(parentRepo, '-c', 'user.name=test', '-c', 'user.email=test@example.com', 'commit', '-m', 'init');

    const env = { home: join(root, 'h'), appData: join(root, 'a'), localAppData: join(root, 'l'), dataDir: join(root, 'data') };
    const cfg = makeConfigV2(env.dataDir, { workspaces: [{ name: 'sub', path: subWs }] });
    const policy = new AccessPolicy(() => cfg, env);

    for (const action of ['status', 'log', 'branch', 'diff', 'show'] as const) {
      await expect(gitInspect({ path: subWs, action }, policy)).rejects.toBeInstanceOf(DeniedError);
    }
    await expect(gitInspect({ path: subWs, action: 'diff', paths: ['../../root-secret.txt'] }, policy)).rejects.toBeInstanceOf(DeniedError);
    await expect(gitInspect({ path: subWs, action: 'show', ref: 'HEAD:root-secret.txt' }, policy)).rejects.toBeInstanceOf(DeniedError);
  });
});
