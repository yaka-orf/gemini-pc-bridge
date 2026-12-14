import { mkdirSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import { clampTimeoutSec, cleanClixml, DEFAULT_TIMEOUT_SEC, runPowerShell } from '../../src/tools/powershell.js';
import { tempDir } from '../helpers.js';

test('日本語を出力できる', async () => {
  expect((await runPowerShell('Write-Output "日本語"')).stdout.trim()).toBe('日本語');
});

test('終了コードを返す', async () => {
  expect((await runPowerShell('exit 3')).exitCode).toBe(3);
});

test('成功時の終了コードは 0', async () => {
  const r = await runPowerShell('Write-Output ok');
  expect(r).toMatchObject({ exitCode: 0, timedOut: false });
});

test('stderr を返す', async () => {
  expect((await runPowerShell('Write-Error "boom"')).stderr).toContain('boom');
});

test('タイムアウトでツリーごと止める', async () => {
  const r = await runPowerShell('Start-Sleep -Seconds 30', { timeoutSec: 1 });
  expect(r.timedOut).toBe(true);
  expect(r.durationMs).toBeLessThan(8000);
});

test('入力待ちのコマンドは、タイムアウトを待たずに失敗する', async () => {
  const r = await runPowerShell('Read-Host "x"', { timeoutSec: 30 });
  expect(r.timedOut).toBe(false);
  expect(r.exitCode !== 0 || r.stderr.length > 0).toBe(true);
});

test('作業フォルダーに日本語パスを指定できる', async () => {
  const jpDir = join(tempDir('gpb-ps-'), '作業フォルダ');
  mkdirSync(jpDir);
  expect((await runPowerShell('(Get-Location).Path', { cwd: jpDir })).stdout.trim()).toBe(realpathSync.native(jpDir));
});

test('巨大な出力は末尾を残して切り詰める', async () => {
  const r = await runPowerShell('foreach ($i in 1..5000) { ("x" * 60) + " line $i" }', { maxOutputChars: 10000 });
  expect(r.stdout.length).toBeLessThan(10100);
  expect(r.stdout.trim().endsWith('line 5000')).toBe(true);
});

test('Write-Error の日本語は文字化けせず、CLIXML にならない', async () => {
  const r = await runPowerShell('Write-Error "日本語のエラー"');
  expect(r.stderr).toContain('日本語のエラー');
  expect(r.stderr).not.toContain('CLIXML');
});

test('成功したときの stderr は空', async () => {
  expect((await runPowerShell('Write-Output ok')).stderr).toBe('');
});

test('Write-Warning は stderr に WARNING: 付きで出る', async () => {
  const r = await runPowerShell('Write-Warning "注意"');
  expect(r.stderr).toContain('WARNING: 注意');
  expect(r.stderr).not.toContain('CLIXML');
});

test('Write-Host の日本語は stdout に入る', async () => {
  expect((await runPowerShell('Write-Host "ホスト出力"')).stdout.trim()).toBe('ホスト出力');
});

test('構文エラーは読める形で stderr に出て、終了コードは 0 以外', async () => {
  const r = await runPowerShell('Write-Output (');
  expect(r.exitCode).not.toBe(0);
  expect(r.stderr.trim().length).toBeGreaterThan(0);
  expect(r.stderr).not.toContain('CLIXML');
});

test('throw は stderr に出て終了コード 1', async () => {
  const r = await runPowerShell('throw "止めます"');
  expect(r.exitCode).toBe(1);
  expect(r.stderr).toContain('止めます');
});

test('ネイティブコマンドの stderr は 1 行のまま出る（ガード）', async () => {
  const r = await runPowerShell('cmd /c "echo native-err 1>&2"');
  expect(r.stderr).toContain('native-err');
  expect(r.stderr).not.toContain('NativeCommandError');
});

test('切り離された孫プロセスがパイプを握っていても、本体の終了後すぐ戻る', async () => {
  const r = await runPowerShell("Start-Process ping -ArgumentList '-n','20','127.0.0.1' -NoNewWindow; Write-Output started", { timeoutSec: 60 });
  expect(r.durationMs).toBeLessThan(8000);
  expect(r.exitCode).toBe(0);
  expect(r.stdout).toContain('started');
});

test('孫プロセスがパイプを直接握っていてもタイムアウトは効く', async () => {
  const r = await runPowerShell("Start-Process ping -ArgumentList '-n','20','127.0.0.1' -NoNewWindow; Start-Sleep -Seconds 30", { timeoutSec: 2 });
  expect(r.timedOut).toBe(true);
  expect(r.durationMs).toBeLessThan(8000);
});

test('cmd の start /b で切り離した孫がいてもタイムアウトは効く', async () => {
  const r = await runPowerShell('cmd /c "start /b ping -n 20 127.0.0.1"; Start-Sleep -Seconds 30', { timeoutSec: 2 });
  expect(r.timedOut).toBe(true);
  expect(r.durationMs).toBeLessThan(8000);
});

test('cleanClixml は CLIXML からエラー文だけを取り出す', () => {
  const raw =
    '#< CLIXML\r\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T></TN><MS><I64 N="SourceId">1</I64></MS></Obj><S S="Error">a &lt;b&gt; &amp; c_x000D__x000A_</S><S S="Error">second_x000D__x000A_</S></Objs>';
  expect(cleanClixml(raw)).toBe('a <b> & c\r\nsecond\r\n');
  expect(cleanClixml('plain text')).toBe('plain text');
});

test('clampTimeoutSec(999) は 600、clampTimeoutSec(0) は 1', () => {
  expect(clampTimeoutSec(999)).toBe(600);
  expect(clampTimeoutSec(0)).toBe(1);
  expect(clampTimeoutSec(120)).toBe(120);
});

test('6.5 万文字を超える長いコマンドも stdin 経由で実行できる', async () => {
  const padding = '# ' + 'x'.repeat(70_000) + '\n';
  const r = await runPowerShell(`${padding}Write-Output "long-command-ok"`);
  expect(r.exitCode).toBe(0);
  expect(r.stdout.trim()).toBe('long-command-ok');
});

test('存在しない cwd や相対パスの cwd は明確なエラーになる', async () => {
  const missing = join(tempDir('gpb-ps-missing-'), 'does-not-exist');
  await expect(runPowerShell('Write-Output ok', { cwd: missing })).rejects.toThrow(/working directory does not exist/i);
  await expect(runPowerShell('Write-Output ok', { cwd: 'relative\\dir' })).rejects.toThrow(/local drive/i);
});

test('ネイティブコマンドの非ゼロ終了コード ($LASTEXITCODE) をそのまま返す', async () => {
  const r1 = await runPowerShell('cmd /c "exit 2"');
  expect(r1.exitCode).toBe(2);

  const r2 = await runPowerShell('cmd /c "exit 2"; cmd /c "exit 0"');
  expect(r2.exitCode).toBe(0);

  const r3 = await runPowerShell('cmd /c "exit 2"; exit 0');
  expect(r3.exitCode).toBe(0);
});

describe('終了コードは最後のコマンドの成否で決まる（PowerShell と同じ）', () => {
  test('途中のネイティブコマンドが失敗しても、最後のコマンドが成功すれば 0', async () => {
    const r = await runPowerShell('cmd /c "exit 3"; Write-Output done');
    expect(r.stdout.trim()).toBe('done');
    expect(r.exitCode).toBe(0);
  });

  test('一致なしで 1 を返す findstr のあとに成功したコマンドがあれば 0', async () => {
    const r = await runPowerShell("'abc' | findstr xyz; Write-Output searched");
    expect(r.exitCode).toBe(0);
  });

  test('最後のネイティブコマンドが失敗すれば、その終了コード', async () => {
    const r = await runPowerShell('Write-Output start; cmd /c "exit 4"');
    expect(r.exitCode).toBe(4);
  });

  test('最後のコマンドがエラーで終わり、ネイティブの終了コードがなければ 1', async () => {
    const r = await runPowerShell("Get-Item -LiteralPath 'C:\\gpb-no-such-file-for-exit-code-test'");
    expect(r.exitCode).toBe(1);
    expect(r.stderr.length).toBeGreaterThan(0);
  });

  test('途中のエラーのあとに成功したコマンドがあれば 0', async () => {
    const r = await runPowerShell("Write-Error 'mid'; Write-Output after");
    expect(r.exitCode).toBe(0);
    expect(r.stdout.trim()).toBe('after');
  });

  test('ネイティブコマンドが stderr に書いても、終了コード 0 なら成功（git の進捗表示など）', async () => {
    const r = await runPowerShell('cmd /c "echo progress 1>&2 & exit 0"');
    expect(r.stderr).toContain('progress');
    expect(r.exitCode).toBe(0);
  });

  test('cmdlet のエラーのあとに、stderr へ書いて成功したネイティブコマンドで終われば 0', async () => {
    const r = await runPowerShell("Write-Error 'mid'; cmd /c \"echo progress 1>&2 & exit 0\"");
    expect(r.exitCode).toBe(0);
  });

  test('行コメントで終わるコマンドでも判定できる', async () => {
    const r = await runPowerShell('cmd /c "exit 6" # trailing comment');
    expect(r.exitCode).toBe(6);
  });

  test('途中のネイティブコマンドが非ゼロ終了したあと最後が PowerShell cmdlet エラーなら 1 を返す', async () => {
    const r = await runPowerShell("cmd /c \"exit 2\"; Get-Item -LiteralPath 'C:\\gpb-no-such-file-for-exit-code-test'");
    expect(r.exitCode).toBe(1);
  });

  test('ネイティブコマンドが stderr に書いて非ゼロ終了すればその終了コードを返す', async () => {
    const r = await runPowerShell('cmd /c "echo native fail 1>&2 & exit 5"');
    expect(r.exitCode).toBe(5);
    expect(r.stderr).toContain('native fail');
  });
});

test('DEFAULT_TIMEOUT_SEC は Gemini Web 60s 制限の内側の 55 秒で、Python UTF-8 環境変数が既定注入される', async () => {
  expect(DEFAULT_TIMEOUT_SEC).toBe(55);
  const r = await runPowerShell('Write-Output "$env:PYTHONUTF8|$env:PYTHONIOENCODING"');
  expect(r.exitCode).toBe(0);
  expect(r.stdout.trim()).toBe('1|utf-8');
});
