import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, expect, test } from 'vitest';
import { AccessPolicy } from '../../src/security/access-policy.js';
import { defaultDenyRules, DeniedError } from '../../src/security/deny.js';
import { JobManager } from '../../src/tools/jobs.js';
import { inspectWorkspace } from '../../src/tools/workspace.js';
import { makeConfigV2, tempDir } from '../helpers.js';

const managers: JobManager[] = [];
afterEach(async () => {
  for (const m of managers.splice(0)) for (const j of m.list()) if (j.status === 'running') await m.stop(j.id);
});

function makeDenyEnv(base: string) {
  return { home: join(base, 'home'), appData: join(base, 'ad'), localAppData: join(base, 'lad'), dataDir: join(base, 'data') };
}

function initGitRepo(dir: string) {
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir, windowsHide: true });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, windowsHide: true });
  execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: dir, windowsHide: true });
  writeFileSync(join(dir, 'README.md'), '# Sample\n', 'utf8');
  writeFileSync(join(dir, 'AGENTS.md'), '# Agent Guide\nFollow TDD.\n', 'utf8');
  writeFileSync(join(dir, '.env'), 'SECRET=1\n', 'utf8');
  execFileSync('git', ['add', 'README.md', 'AGENTS.md'], { cwd: dir, windowsHide: true });
  execFileSync('git', ['commit', '-m', 'initial commit'], { cwd: dir, windowsHide: true });
  writeFileSync(join(dir, 'untracked.txt'), 'wip\n', 'utf8');
}

test('inspectWorkspace は登録ワークスペース名で Git 状態・コミット・構成・AGENTS.md・関連ジョブを 1 往復で返す', async () => {
  const base = tempDir('gpb-ws-inspect-');
  const repo = join(base, 'my-repo');
  const other = join(base, 'other-repo');
  mkdirSync(repo, { recursive: true });
  mkdirSync(other, { recursive: true });
  initGitRepo(repo);

  const jobsDir = join(base, 'jobs');
  mkdirSync(jobsDir, { recursive: true });
  writeFileSync(
    join(jobsDir, 'j_repo.json'),
    JSON.stringify({
      id: 'j_repo',
      command: 'npm test',
      cwd: repo,
      startedAt: '2026-12-14T00:00:00.000Z',
      endedAt: '2026-12-14T00:00:02.000Z',
      status: 'exited',
      exitCode: 0,
    }),
  );
  writeFileSync(join(jobsDir, 'j_repo.log'), 'ok\n');
  writeFileSync(
    join(jobsDir, 'j_other.json'),
    JSON.stringify({
      id: 'j_other',
      command: 'cargo build',
      cwd: other,
      startedAt: '2026-12-14T01:00:00.000Z',
      endedAt: '2026-12-14T01:00:02.000Z',
      status: 'exited',
      exitCode: 0,
    }),
  );
  writeFileSync(join(jobsDir, 'j_other.log'), 'other\n');

  const jobs = new JobManager(jobsDir);
  managers.push(jobs);
  const env = makeDenyEnv(base);
  const deny = defaultDenyRules(env, []);

  const res = await inspectWorkspace(
    { workspace: 'MY-REPO', logLimit: 3 },
    {
      workspaces: [{ name: 'my-repo', path: repo }],
      guard: deny,
      jobs,
    },
  );

  expect(res.workspaceName).toBe('my-repo');
  expect(res.path).toBe(repo);
  expect(res.directory.entries.map((e) => e.name)).toContain('AGENTS.md');
  expect(JSON.stringify(res)).not.toContain('SECRET=1');
  expect(res.git.isGitRepo).toBe(true);
  if (res.git.isGitRepo) {
    expect(res.git.branch).toContain('main');
    expect(res.git.status).toContain('untracked.txt');
    expect(res.git.recentCommits).toContain('initial commit');
  }
  expect(res.guides).toHaveLength(1);
  expect(res.guides[0]!.name).toBe('AGENTS.md');
  expect(res.guides[0]!.text).toContain('Follow TDD.');
  expect(res.jobs.runningCount).toBe(0);
  expect(res.jobs.recent.map((j) => j.id)).toEqual(['j_repo']);
});

test('inspectWorkspace は workspace-only でワークスペース外パスを拒否し、親リポジトリ越境の Git を非 Git 扱いで隔離する', async () => {
  const base = tempDir('gpb-ws-boundary-');
  const parentRepo = join(base, 'parent-repo');
  const subWs = join(parentRepo, 'packages', 'app');
  const outside = join(base, 'outside');
  mkdirSync(subWs, { recursive: true });
  mkdirSync(outside, { recursive: true });
  initGitRepo(parentRepo);
  writeFileSync(join(subWs, 'AGENTS.md'), '# Sub App\n', 'utf8');

  const env = makeDenyEnv(base);
  const cfg = makeConfigV2(base, {
    security: {
      accessMode: 'workspace-only',
      toolProfile: 'files-only',
      disabledTools: [],
      extraDeniedPaths: [],
      extraDeniedPatterns: [],
    },
    workspaces: [{ name: 'app', path: subWs }],
  });
  const policy = new AccessPolicy(() => cfg, env);
  const jobs = new JobManager(join(base, 'jobs'));
  managers.push(jobs);

  await expect(inspectWorkspace({ path: outside }, { workspaces: cfg.workspaces, guard: policy, jobs })).rejects.toThrow(DeniedError);

  const res = await inspectWorkspace({ workspace: 'app' }, { workspaces: cfg.workspaces, guard: policy, jobs });
  expect(res.git.isGitRepo).toBe(false);
  expect(res.guides.map((g) => g.name)).toEqual(['AGENTS.md']);
});

test('inspectWorkspace は非 Git フォルダ・引数排他違反・保護パスを正しく処理する', async () => {
  const base = tempDir('gpb-ws-nongit-');
  const folder = join(base, 'plain');
  mkdirSync(folder, { recursive: true });
  writeFileSync(join(folder, 'AGENTS.md'), 'guide', 'utf8');
  const env = makeDenyEnv(base);
  const sshDir = join(env.home, '.ssh');
  mkdirSync(sshDir, { recursive: true });
  const deny = defaultDenyRules(env, []);
  const jobs = new JobManager(join(base, 'jobs'));
  managers.push(jobs);

  const res = await inspectWorkspace({ path: folder, includeGuideFiles: false }, { guard: deny, jobs });
  expect(res.git.isGitRepo).toBe(false);
  expect(res.guides).toHaveLength(0);

  await expect(inspectWorkspace({}, { guard: deny, jobs })).rejects.toThrow(/workspace or path/i);
  await expect(inspectWorkspace({ workspace: 'a', path: folder }, { guard: deny, jobs })).rejects.toThrow(/workspace or path/i);
  await expect(inspectWorkspace({ workspace: 'missing' }, { workspaces: [], guard: deny, jobs })).rejects.toThrow(/unknown workspace/i);
  await expect(inspectWorkspace({ path: sshDir }, { guard: deny, jobs })).rejects.toThrow(DeniedError);
});
