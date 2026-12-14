import { createServer, type AddressInfo } from 'node:net';
import { describe, expect, test } from 'vitest';
import { listPorts, parseNetstatListening, parseTasklistCsv } from '../../src/tools/ports.js';

describe('listPorts', () => {
  test('parseNetstatListening と parseTasklistCsv が IPv4/IPv6 の LISTENING とプロセス名（.exe 除去）を正しく解釈する', () => {
    const netstatOut = [
      '',
      'Active Connections',
      '  Proto  Local Address          Foreign Address        State           PID',
      '  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       2944',
      '  TCP    127.0.0.1:18443        0.0.0.0:0              LISTENING       15232',
      '  TCP    127.0.0.1:18443        127.0.0.1:54321        ESTABLISHED     15232',
      '  TCP    [::1]:8080             [::]:0                 LISTENING       9999',
      '  TCP    [::]:445               [::]:0                 LISTENING       4',
      '  UDP    0.0.0.0:5353           *:*                                    1234',
    ].join('\r\n');
    expect(parseNetstatListening(netstatOut)).toEqual([
      { localAddress: '0.0.0.0', localPort: 135, pid: 2944 },
      { localAddress: '127.0.0.1', localPort: 18443, pid: 15232 },
      { localAddress: '::1', localPort: 8080, pid: 9999 },
      { localAddress: '::', localPort: 445, pid: 4 },
    ]);

    const tasklistOut = [
      '"System","4","Services","0","38,768 K"',
      '"node.exe","15232","Console","1","45,120 K"',
      '"svchost.EXE","2944","Services","0","12,000 K"',
    ].join('\r\n');
    const map = parseTasklistCsv(tasklistOut);
    expect(map.get(4)).toBe('System');
    expect(map.get(15232)).toBe('node');
    expect(map.get(2944)).toBe('svchost');
  });

  test('ローカルで待ち受けている自プロセスのポートを検出し、port・processFilter・limit で絞り込める', async () => {
    const srv = createServer();
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
    const port = (srv.address() as AddressInfo).port;
    try {
      const byPort = await listPorts({ port });
      expect(byPort.length).toBeGreaterThanOrEqual(1);
      expect(byPort[0]).toMatchObject({
        localAddress: '127.0.0.1',
        localPort: port,
        pid: process.pid,
      });
      expect(byPort[0]!.processName?.toLowerCase()).toBe('node');

      const byProc = await listPorts({ processFilter: 'NODE', limit: 200 });
      expect(byProc.some((p) => p.localPort === port && p.pid === process.pid)).toBe(true);

      const limited = await listPorts({ limit: 2 });
      expect(limited.length).toBeLessThanOrEqual(2);

      const none = await listPorts({ processFilter: '__no_such_process_name_xyz__' });
      expect(none).toEqual([]);
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });
});
