const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { spawn } = require('node:child_process');
const path = require('node:path');
const { cleanAsm, parseCounters, parseGoObjdump } = require('../server.js');

const ROOT = path.join(__dirname, '..');
let proc, port;

function startServer(env = {}) {
  return new Promise((resolve, reject) => {
    const p = spawn('node', ['server.js'], { cwd: ROOT, env: { ...process.env, PORT: '0', ...env } });
    let out = '';
    p.stdout.on('data', (d) => { out += d; const m = out.match(/listening on http:\/\/[\d.]+:(\d+)/); if (m) resolve({ p, port: Number(m[1]) }); });
    p.on('exit', (c) => reject(new Error('server exited ' + c + ' ' + out)));
    setTimeout(() => reject(new Error('server start timeout')), 8000);
  });
}
function req(method, p, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers }, (res) => {
      let buf = ''; res.on('data', (d) => (buf += d)); res.on('end', () => resolve({ status: res.statusCode, body: buf, headers: res.headers }));
    });
    r.on('error', reject); if (body) r.write(body); r.end();
  });
}
const GOOD = { 'X-C2C': '1', 'Content-Type': 'application/json' };
async function run(lang, code) {
  const res = await req('POST', '/api/run', { headers: GOOD, body: JSON.stringify({ lang, code }) }).catch((e) => { throw e; });
  return res;
}
/** Streams /api/run, releases the gate when 'ready' arrives, collects all events. */
function trace(lang, code, stdin) {
  return new Promise((resolve, reject) => {
    const events = [];
    const r = http.request({ host: '127.0.0.1', port, method: 'POST', path: '/api/run', headers: GOOD }, (res) => {
      let buf = '';
      res.on('data', (d) => {
        buf += d; let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const e = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); events.push(e);
          if (e.type === 'ready') req('POST', '/api/go?id=' + e.id, { headers: GOOD });
        }
      });
      res.on('end', () => resolve(events));
    });
    r.on('error', reject); r.end(JSON.stringify({ lang, code, stdin }));
  });
}

test.before(async () => { ({ p: proc, port } = await startServer({ C2C_TIMEOUT_MS: '2000' })); });
test.after(() => proc && proc.kill());

test('GET / serves the dashboard and /lib.js', async () => {
  const a = await req('GET', '/'); assert.strictEqual(a.status, 200); assert.match(a.body, /Code → CPU/);
  const b = await req('GET', '/lib.js'); assert.strictEqual(b.status, 200); assert.match(b.body, /detect/);
});
test('path traversal is not possible', async () => {
  const r = await req('GET', '/../server.js'); assert.strictEqual(r.status, 404);
  const s = await req('GET', '/%2e%2e/server.js'); assert.strictEqual(s.status, 404);
});
test('/api/info lists tools and mode', async () => {
  const r = await req('GET', '/api/info'); const j = JSON.parse(r.body);
  assert.strictEqual(j.mode, 'local'); assert.ok('python' in j.tools);
});
test('security: the page may not load other sites or be framed', async () => {
  const r = await req('GET', '/'); const csp = r.headers['content-security-policy'] || '';
  assert.ok(/default-src 'self'/.test(csp) && /connect-src 'self'/.test(csp) && /frame-ancestors 'none'/.test(csp), csp);
  assert.ok(!/https?:/.test(csp), 'no outside site is allowed');
});
test('a bad PORT, or a port in use, gives one clear line and exit code 1 (no stack trace)', async () => {
  const run = (env) => new Promise((resolve) => {
    const p = spawn('node', ['server.js'], { cwd: ROOT, env: { ...process.env, ...env } });
    let err = ''; p.stderr.on('data', (d) => (err += d)); p.on('exit', (code) => resolve({ code, err }));
    setTimeout(() => p.kill(), 6000);
  });
  const bad = await run({ PORT: 'abc' });
  assert.strictEqual(bad.code, 1); assert.match(bad.err, /PORT must be a whole number/); assert.ok(!/\bat .*\(/.test(bad.err), bad.err);
  const busy = await run({ PORT: String(port) });
  assert.strictEqual(busy.code, 1); assert.match(busy.err, /already in use/); assert.ok(!/\bat .*\(/.test(busy.err), busy.err);
});
test('security: foreign Host header (DNS rebinding) is rejected', async () => {
  const r = await req('GET', '/api/info', { headers: { Host: 'evil.example.com' } }); assert.strictEqual(r.status, 403);
});
test('security: POST without X-C2C header is rejected (CSRF)', async () => {
  const r = await req('POST', '/api/run', { body: JSON.stringify({ lang: 'python', code: 'print(1)' }) }); assert.strictEqual(r.status, 403);
});
test('security: cross-origin POST is rejected', async () => {
  const r = await req('POST', '/api/run', { headers: { ...GOOD, Origin: 'https://evil.example.com' }, body: JSON.stringify({ lang: 'python', code: 'print(1)' }) });
  assert.strictEqual(r.status, 403);
});
test('security: oversized code is rejected', async () => {
  const r = await run('python', 'x=1\n'.repeat(60000)).catch(() => ({ status: 0 })); assert.ok([413, 0].includes(r.status));
});
test('security: C2C_PUBLIC without sandbox refuses to start', async () => {
  const code = await new Promise((res) => { const p = spawn('node', ['server.js'], { cwd: ROOT, env: { ...process.env, PORT: '0', C2C_PUBLIC: '1' } }); p.on('exit', res); });
  assert.notStrictEqual(code, 0);
});

test('python: full trace — bytecode, stdout, hardware stats', async (t) => {
  const info = JSON.parse((await req('GET', '/api/info')).body); if (!info.tools.python) return t.skip('no python3');
  const ev = await trace('python', 'print(sum(range(100000)))');
  const types = ev.map((e) => e.type);
  assert.ok(types.includes('ir') && types.includes('ready') && types.includes('exit'));
  assert.match(ev.find((e) => e.type === 'ir').text, /LOAD_NAME|LOAD_CONST/);
  assert.strictEqual(ev.filter((e) => e.type === 'stdout').map((e) => e.text).join('').trim(), '4999950000');
  assert.strictEqual(ev.find((e) => e.type === 'exit').code, 0);
});
test('c: compile error is reported, no process is started', async (t) => {
  const info = JSON.parse((await req('GET', '/api/info')).body); if (!info.tools.c) return t.skip('no cc');
  const ev = await trace('c', 'int main( { return 0 }');
  const exit = ev.find((e) => e.type === 'exit'); assert.strictEqual(exit.code, 1); assert.ok(ev.some((e) => e.type === 'stderr'));
  assert.ok(!ev.some((e) => e.type === 'spawn'));
});
test('c: assembly is mapped back to source lines', async (t) => {
  const info = JSON.parse((await req('GET', '/api/info')).body); if (!info.tools.c) return t.skip('no cc');
  const ev = await trace('c', '#include <stdio.h>\nint main(void){\n  int x = 41;\n  x += 1;\n  printf("%d\\n", x);\n  return 0;\n}\n');
  const ir = ev.find((e) => e.type === 'ir'); assert.ok(ir.map && ir.map.some((n) => n === 3 || n === 4), 'expected .loc-derived line numbers');
  assert.strictEqual(ev.filter((e) => e.type === 'stdout').map((e) => e.text).join('').trim(), '42');
});
test('timeout kills runaway programs', async (t) => {
  const info = JSON.parse((await req('GET', '/api/info')).body); if (!info.tools.python) return t.skip('no python3');
  const t0 = Date.now(); const ev = await trace('python', 'while True: pass');
  assert.ok(Date.now() - t0 < 8000); assert.ok(ev.some((e) => e.type === 'note' && /Timed out/.test(e.text)));
});
test('stdin is passed to the program, and reading without it hits end-of-input', async (t) => {
  const info = JSON.parse((await req('GET', '/api/info')).body); if (!info.tools.python) return t.skip('no python3');
  const out = (ev) => ev.filter((e) => e.type === 'stdout').map((e) => e.text).join('').trim();
  const fed = await trace('python', 'a = input()\nb = input()\nprint(int(a) + int(b))', '40\n2\n');
  assert.strictEqual(out(fed), '42');
  const none = await trace('python', 'import sys\nprint(len(sys.stdin.read()))');
  assert.strictEqual(out(none), '0'); assert.strictEqual(none.find((e) => e.type === 'exit').code, 0);
  const unread = await trace('python', 'print("ok")', 'x'.repeat(60000)); // never read: must not break the server
  assert.strictEqual(out(unread), 'ok');
});
test('oversized stdin is refused', async () => {
  const r = await req('POST', '/api/run', { headers: GOOD, body: JSON.stringify({ lang: 'python', code: 'print(1)', stdin: 'x'.repeat(65537) }) });
  assert.strictEqual(r.status, 413);
});
test('output flood is capped', async (t) => {
  const info = JSON.parse((await req('GET', '/api/info')).body); if (!info.tools.python) return t.skip('no python3');
  const ev = await trace('python', 'import sys\nwhile True: sys.stdout.write("x"*4096)');
  assert.ok(ev.some((e) => e.type === 'note' && /Output exceeded|Timed out/.test(e.text)));
  assert.ok(ev.filter((e) => e.type === 'stdout').reduce((a, e) => a + e.text.length, 0) <= 70 * 1024);
});
test('secrets in the environment are not visible to the program', async (t) => {
  const info = JSON.parse((await req('GET', '/api/info')).body); if (!info.tools.python) return t.skip('no python3');
  const main = port; const { p, port: pt } = await startServer({ MY_SECRET_TOKEN: 'hunter2' }); port = pt;
  try { const ev = await trace('python', 'import os\nprint(os.environ.get("MY_SECRET_TOKEN","absent"))'); assert.strictEqual(ev.filter((e) => e.type === 'stdout').map((e) => e.text).join('').trim(), 'absent'); }
  finally { p.kill(); port = main; }
});

test('parseCounters: macOS `time -l` footer', () => {
  const s = 'oops\n        0.09 real         0.08 user         0.00 sys\n            11141120  maximum resident set size\n                 876  page reclaims\n                   0  voluntary context switches\n                  29  involuntary context switches\n          1841174017  instructions retired\n           287701342  cycles elapsed\n             4867136  peak memory footprint\n';
  const { stats, clean } = parseCounters(s);
  assert.strictEqual(stats.instructions, 1841174017); assert.strictEqual(stats.cycles, 287701342); assert.strictEqual(stats.maxRssB, 11141120); assert.strictEqual(clean.trim(), 'oops');
});
test('parseCounters: GNU `time -v` + `perf stat -x,` (Linux)', () => {
  const s = 'warn\n123456,,instructions:u,100,100.00,,\n65432,,cycles:u,100,100.00,,\n9000,,branches:u,100,100.00,,\n90,,branch-misses:u,100,100.00,,\n5000,,cache-references:u,100,100.00,,\n50,,cache-misses:u,100,100.00,,\n\tCommand being timed: "x"\n\tUser time (seconds): 0.12\n\tSystem time (seconds): 0.01\n\tMaximum resident set size (kbytes): 8268\n\tMinor (reclaiming a frame) page faults: 1234\n\tVoluntary context switches: 3\n\tInvoluntary context switches: 1\n';
  const { stats, clean } = parseCounters(s);
  assert.deepStrictEqual([stats.instructions, stats.cycles, stats.branches, stats.branchMisses, stats.cacheRefs, stats.cacheMisses], [123456, 65432, 9000, 90, 5000, 50]);
  assert.strictEqual(stats.maxRssB, 8268 * 1024); assert.strictEqual(stats.pageFaults, 1234); assert.strictEqual(stats.user, 0.12); assert.strictEqual(clean.trim(), 'warn');
});
test('cleanAsm: keeps only user functions and maps .loc lines', () => {
  const asm = '\t.file\t1 "/tmp/x/main.c"\n\t.globl\t_main\n_main:\n\t.loc\t1 3 5\n\tmov w0, #1\n\t.loc\t1 4 5\n\tret\n_other:\n\tnop\n';
  const r = cleanAsm(asm, 'c'); const lines = r.text.split('\n');
  assert.deepStrictEqual(lines, ['_main:', '  mov w0, #1', '  ret']); assert.deepStrictEqual(r.map, [null, 3, 4]);
});
test('parseGoObjdump: extracts instructions and source lines', () => {
  const out = 'TEXT main.main(SB) /tmp/x/main.go\n  main.go:5\t0x1000\t4881ec18000000\tSUBQ $0x18, SP\n  main.go:6\t0x1007\tc3\tRET\n';
  const r = parseGoObjdump(out); assert.deepStrictEqual(r.text.split('\n'), ['main.main(SB):', '  SUBQ $0x18, SP', '  RET']); assert.deepStrictEqual(r.map, [null, 5, 6]);
});

test('parseGoObjdump: handles the tab-padded columns real objdump prints', () => {
  const out = 'TEXT main.main(SB) /tmp/main.go\n  main.go:3\t\t0x8f480\t\t\tf9400b90\t\tMOVD 16(R28), R16\t\t\t\n  main.go:4\t\t0x8f484\t\t\teb3063ff\t\tCMP R16, RSP\t\t\t\t\n';
  const r = parseGoObjdump(out); assert.deepStrictEqual(r.text.split('\n'), ['main.main(SB):', '  MOVD 16(R28), R16', '  CMP R16, RSP']); assert.deepStrictEqual(r.map, [null, 3, 4]);
});

// Every language whose toolchain is installed must: produce real lowered code, yield extractable instructions, and print the right answer.
const C = require('../public/lib.js');
const MATRIX = {
  python: ['print(6*7)', '42'],
  javascript: ['console.log(6*7)', '42'],
  typescript: ['interface P { x: number }\nconst p: P = { x: 6 };\nconsole.log(p.x * 7);', '42'],
  c: ['#include <stdio.h>\nint main(void){ printf("%d\\n", 6*7); return 0; }', '42'],
  cpp: ['#include <iostream>\nint main(){ std::cout << 6*7 << std::endl; }', '42'],
  rust: ['fn main() { println!("{}", 6 * 7); }', '42'],
  go: ['package main\nimport "fmt"\nfunc main() { fmt.Println(6 * 7) }', '42'],
  java: ['public class Main { public static void main(String[] a) { System.out.println(6 * 7); } }', '42'],
  ruby: ['puts 6 * 7', '42'],
  php: ['<?php\necho 6 * 7, "\\n";', '42'],
  perl: ['use strict;\nmy $x = 6;\nprint $x * 7, "\\n";', '42'],
  lua: ['print(6 * 7)', '42'],
  swift: ['print(6 * 7)', '42'],
  fortran: ['program main\n  print *, 6*7\nend program main\n', '42'],
  bash: ['#!/bin/bash\necho $((6 * 7))', '42'],
};
for (const [lang, [code, want]] of Object.entries(MATRIX)) {
  test(`matrix/${lang}: real IR + correct output`, async (t) => {
    const info = JSON.parse((await req('GET', '/api/info')).body); if (!info.tools[lang]) return t.skip(`${lang} toolchain not installed`);
    const ev = await trace(lang, code);
    const exit = ev.find((e) => e.type === 'exit');
    assert.strictEqual(exit.code, 0, ev.filter((e) => e.type === 'stderr').map((e) => e.text).join(''));
    assert.strictEqual(ev.filter((e) => e.type === 'stdout').map((e) => e.text).join('').trim(), want);
    const ir = ev.find((e) => e.type === 'ir'); assert.ok(ir && ir.text.trim().length > 0, 'expected lowered code');
    if (!['php', 'bash'].includes(lang)) assert.ok(C.extractInstrs(ir.text, { asm: C.ENV[lang].kind === 'native', map: ir.map || [] }).length > 0, 'expected extractable instructions');
  });
}
