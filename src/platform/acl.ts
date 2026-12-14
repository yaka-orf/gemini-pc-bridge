import { execFileSync } from 'node:child_process';

function currentUsername(): string {
  const user = process.env.USERNAME;
  if (!user) throw new Error('USERNAME is not set');
  return user;
}

/** Restricts a directory ACL to the current owner and Local SYSTEM (with object/container inheritance). */
export function restrictDirAcl(dirPath: string): void {
  const user = currentUsername();
  execFileSync(
    'icacls',
    [dirPath, '/inheritance:r', '/remove', '*S-1-1-0', '/remove', '*S-1-5-32-545', '/grant:r', `${user}:(OI)(CI)F`, '*S-1-5-18:(OI)(CI)F'],
    {
      windowsHide: true,
      stdio: 'ignore',
    },
  );
}

/** Restricts a single file ACL to the current owner and Local SYSTEM (no inheritance flags). */
export function restrictFileAcl(filePath: string): void {
  const user = currentUsername();
  execFileSync(
    'icacls',
    [filePath, '/inheritance:r', '/remove', '*S-1-1-0', '/remove', '*S-1-5-32-545', '/grant:r', `${user}:F`, '*S-1-5-18:F'],
    {
      windowsHide: true,
      stdio: 'ignore',
    },
  );
}
