/**
 * 親プロセスが終わったら onGone を 1 回だけ呼ぶ。返り値の関数で見張りをやめる。
 *
 * タスク スケジューラの Stop-ScheduledTask は親の conhost.exe だけを止め、子の node.exe
 * （このブリッジ）がポートを掴んだまま残ることがある。親の終了に合わせて自分も終わるために使う。
 */
export function watchParent(pid: number, onGone: () => void, intervalMs = 2000): () => void {
  let stopped = false;
  const timer = setInterval(() => {
    if (stopped || isAlive(pid)) return;
    stop();
    onGone();
  }, intervalMs);
  timer.unref();
  function stop(): void {
    stopped = true;
    clearInterval(timer);
  }
  return stop;
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    // EPERM は、存在するが権限がないプロセス。
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
}
