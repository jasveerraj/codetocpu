#!/usr/bin/env node
/* Code → CPU live tracer — zero-dependency server.
 *
 * Compiles/runs pasted code on THIS machine and streams real artifacts (bytecode/assembly)
 * and real process metrics to the dashboard as NDJSON.
 *
 * SAFETY MODEL
 *   default        binds 127.0.0.1, validates Host + Origin + custom header (blocks CSRF / DNS-rebinding
 *                  from malicious web pages). Code runs with YOUR user permissions — only paste code you trust.
 *   C2C_PUBLIC=1   binds 0.0.0.0 for hosting. Refuses to start unless C2C_SANDBOXED=1 (set by the Dockerfile)
 *                  — i.e. unless it is running inside a container/VM you consider disposable.
 */
'use strict';
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFile } = require('child_process');

const VERSION = require('./package.json').version;
const PUBLIC = process.env.C2C_PUBLIC === '1';
const SANDBOXED = process.env.C2C_SANDBOXED === '1';
const PORT = process.env.PORT === undefined ? 4317 : Number(process.env.PORT);
const HOST = PUBLIC ? '0.0.0.0' : '127.0.0.1';
const TIMEOUT_MS = Number(process.env.C2C_TIMEOUT_MS) || 10000;
const MAX_CONCURRENT = Number(process.env.C2C_MAX_CONCURRENT) || (PUBLIC ? 4 : 3);
const RATE_PER_MIN = Number(process.env.C2C_RATE_PER_MIN) || (PUBLIC ? 12 : 1000);
const ALLOWED_HOSTS = new Set((process.env.C2C_ALLOWED_HOSTS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
const MAX_CODE = 100000, MAX_STDIN = 64 * 1024, MAX_OUT = 64 * 1024;
const IS_MAC = process.platform === 'darwin', IS_LINUX = process.platform === 'linux';

if (PUBLIC && !SANDBOXED) {
  console.error('Refusing to start: C2C_PUBLIC=1 exposes remote code execution. Run inside the provided Docker image (sets C2C_SANDBOXED=1) or a disposable VM.');
  process.exit(1);
}

/* ---------------- language table ---------------- */
const LANGS = {
  python: { ext: 'py', tool: 'python3', check: ['--version'], irLabel: 'CPython bytecode (dis)' },
  javascript: { ext: 'js', tool: 'node', check: ['--version'], irLabel: 'V8 Ignition bytecode' },
  typescript: { ext: 'ts', tool: 'node', check: ['--version'], irLabel: 'V8 Ignition bytecode (types stripped)' },
  c: { ext: 'c', tool: 'cc', check: ['--version'], irLabel: 'Assembly (cc -S -g) — mapped to source lines' },
  cpp: { ext: 'cpp', tool: 'c++', check: ['--version'], irLabel: 'Assembly (c++ -S -g) — mapped to source lines' },
  rust: { ext: 'rs', tool: 'rustc', check: ['--version'], irLabel: 'Assembly (rustc --emit asm) — mapped to source lines' },
  go: { ext: 'go', tool: 'go', check: ['version'], irLabel: 'Assembly (go tool objdump) — mapped to source lines' },
  java: { ext: 'java', tool: 'javac', check: ['--version'], irLabel: 'JVM bytecode (javap -c)' },
  ruby: { ext: 'rb', tool: 'ruby', check: ['--version'], irLabel: 'YARV bytecode' },
  php: { ext: 'php', tool: 'php', check: ['--version'], irLabel: 'Zend opcodes' },
  perl: { ext: 'pl', tool: 'perl', check: ['--version'], irLabel: 'Perl op tree (B::Concise)' },
  lua: { ext: 'lua', tool: 'luac', check: ['-v'], irLabel: 'Lua VM bytecode (luac -l)' },
  swift: { ext: 'swift', tool: 'swiftc', check: ['--version'], irLabel: 'Assembly (swiftc -emit-assembly) — mapped to source lines' },
  fortran: { ext: 'f90', tool: 'gfortran', check: ['--version'], irLabel: 'Assembly (gfortran -S -g) — mapped to source lines' },
  bash: { ext: 'sh', tool: 'bash', check: ['--version'], irLabel: 'Shell source' },
};
const toolCache = new Map();
function hasTool(lang) {
  const spec = LANGS[lang]; if (!spec) return Promise.resolve(false);
  const key = spec.tool + spec.check.join(' ');
  if (!toolCache.has(key)) toolCache.set(key, new Promise((res) => execFile(spec.tool, spec.check, { timeout: 4000 }, (e) => res(!e))));
  return toolCache.get(key);
}
const caps = { time: null, perf: false };
async function detectCaps() {
  if (IS_MAC && fs.existsSync('/usr/bin/time')) caps.time = 'mac';
  else if (IS_LINUX && fs.existsSync('/usr/bin/time')) caps.time = 'gnu';
  if (IS_LINUX) caps.perf = await new Promise((res) => execFile('perf', ['stat', '-e', 'instructions', '--', 'true'], { timeout: 4000 }, (e, o, err) => res(!e && /instructions/.test(String(err) + String(o)) && !/not supported/.test(String(err)))));
}

/* ---------------- helpers ---------------- */
function runCapture(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    const { timeoutMs = 15000, ...spawnOpts } = opts;
    const p = spawn(cmd, args, spawnOpts);
    let out = '', err = '';
    const t = setTimeout(() => p.kill('SIGKILL'), timeoutMs);
    p.stdout.on('data', (d) => { if (out.length < 2e6) out += d; });
    p.stderr.on('data', (d) => { if (err.length < 2e6) err += d; });
    p.on('error', (e) => { clearTimeout(t); resolve({ code: -1, out, err: String(e) }); });
    p.on('close', (code) => { clearTimeout(t); resolve({ code, out, err }); });
  });
}
const SECRET_RE = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE)/i;
function scrubbedEnv() { const e = {}; for (const [k, v] of Object.entries(process.env)) if (!SECRET_RE.test(k)) e[k] = v; return e; }
const clip = (s, n = 400) => s.split('\n').slice(0, n).join('\n');

/** Clean assembly text and build a source-line map using `.loc` debug directives. */
function cleanAsm(asm, ext) {
  const mainFiles = new Set();
  // `.file 1 "main.c"` (gcc) or `.file 1 "/dir" "main.c"` (clang/rustc) — find which index is OUR file
  for (const l of asm.split('\n')) { const m = l.match(/^\s*\.file\s+(\d+)\s+"([^"]*)"(?:\s+"([^"]*)")?/); if (m && new RegExp(`(^|/)main\\.${ext}$`).test(m[3] || m[2])) mainFiles.add(m[1]); }
  const blocks = []; let cur = { head: null, lines: [], mapped: false }; let loc = null;
  const push = () => { if (cur.lines.length || cur.head) blocks.push(cur); };
  for (const raw of asm.split('\n')) {
    const l = raw.replace(/\t/g, '  ');
    const m = raw.match(/^\s*\.loc\s+(\d+)\s+(\d+)/);
    if (m) { loc = mainFiles.has(m[1]) ? Number(m[2]) : null; continue; }
    if (!l.trim() || /^\s*;/.test(l) || /^\s*\.(cfi_|file|build_version|section|p2align|globl|private_extern|subsections_via|ident|size|type|addrsig|text$|weak|hidden|cv_|bss|data|zero|align|balign|word|quad|byte|short|ascii|asciz|long|set|uleb|sleb|p2alignl|literal|cstring|const)/.test(l)) continue;
    if (/^[A-Za-z_$.][^\s:]*:/.test(l)) { push(); cur = { head: l, lines: [], mapped: false }; loc = null; continue; }
    cur.lines.push([l, loc]); if (loc) cur.mapped = true;
  }
  push();
  let use = blocks.filter((b) => b.mapped);
  if (!use.length) use = blocks;
  const text = [], map = [];
  for (const b of use) { if (b.head) { text.push(b.head); map.push(null); } for (const [l, n] of b.lines) { text.push(l); map.push(n); } }
  return { text: text.slice(0, 450).join('\n'), map: map.slice(0, 450) };
}
function parseGoObjdump(out) {
  const text = [], map = [];
  for (const l of out.split('\n')) {
    if (l.startsWith('TEXT ')) { text.push(l.replace(/^TEXT\s+/, '').replace(/\s+\/.*$/, '') + ':'); map.push(null); continue; }
    const p = l.trim().split(/\t+/); if (p.length < 4) continue; // objdump pads columns with runs of tabs
    const m = p[0].match(/main\.go:(\d+)/); text.push('  ' + p[3]); map.push(m ? Number(m[1]) : null);
  }
  return { text: text.slice(0, 450).join('\n'), map: map.slice(0, 450) };
}

/* ---------------- process-tree sampler ---------------- */
function sampleTree(rootPid) {
  return new Promise((resolve) => {
    execFile('ps', ['-A', '-o', 'pid=,ppid=,%cpu=,rss='], (e, out) => {
      if (e) return resolve(null);
      const kids = new Map();
      for (const line of out.trim().split('\n')) {
        const [pid, ppid, cpu, rss] = line.trim().split(/\s+/).map(Number);
        if (!kids.has(ppid)) kids.set(ppid, []);
        kids.get(ppid).push({ pid, cpu, rss });
      }
      let cpu = 0, rss = 0, n = 0; const stack = [rootPid], seen = new Set();
      while (stack.length) { const p = stack.pop(); if (seen.has(p)) continue; seen.add(p); for (const c of kids.get(p) || []) { cpu += c.cpu; rss += c.rss; n++; stack.push(c.pid); } }
      resolve({ cpu, rssKB: rss, procs: n });
    });
  });
}

/* ---------------- counters: macOS `time -l`, GNU `time -v`, optional `perf stat` ---------------- */
function parseCounters(stderr) {
  const pick = (re) => { const m = stderr.match(re); return m ? Number(m[1]) : null; };
  const s = {};
  // macOS
  s.maxRssB = pick(/(\d+)\s+maximum resident set size/); s.pageFaults = pick(/(\d+)\s+page reclaims/);
  s.volCtx = pick(/(\d+)\s+voluntary context switches/); s.invCtx = pick(/(\d+)\s+involuntary context switches/);
  s.instructions = pick(/(\d+)\s+instructions retired/); s.cycles = pick(/(\d+)\s+cycles elapsed/);
  s.peakFootprintB = pick(/(\d+)\s+peak memory footprint/);
  s.user = pick(/([\d.]+)\s+user/); s.sys = pick(/([\d.]+)\s+sys/);
  // GNU time -v
  const kb = pick(/Maximum resident set size \(kbytes\):\s*(\d+)/); if (kb != null) s.maxRssB = kb * 1024;
  const mf = pick(/Minor \(reclaiming a frame\) page faults:\s*(\d+)/); if (mf != null) s.pageFaults = mf;
  const vc = pick(/Voluntary context switches:\s*(\d+)/); if (vc != null) s.volCtx = vc;
  const ic = pick(/Involuntary context switches:\s*(\d+)/); if (ic != null) s.invCtx = ic;
  const ut = pick(/User time \(seconds\):\s*([\d.]+)/); if (ut != null) s.user = ut;
  const st = pick(/System time \(seconds\):\s*([\d.]+)/); if (st != null) s.sys = st;
  // perf stat -x,
  const ev = (name) => { const m = stderr.match(new RegExp(`^(\\d+),[^,]*,(?:[\\w]+/)?${name}\\b`, 'm')); return m ? Number(m[1]) : null; };
  for (const [k, n] of [['instructions', 'instructions'], ['cycles', 'cycles'], ['branches', 'branches'], ['branchMisses', 'branch-misses'], ['cacheRefs', 'cache-references'], ['cacheMisses', 'cache-misses']]) { const v = ev(n); if (v != null) s[k] = v; }
  // strip everything the wrappers appended
  let cut = stderr.length;
  for (const re of [/\n?\s*[\d.]+\s+real\s/, /\n?\s*Command being timed:/, /^\d+,[^,]*,(?:\w+\/)?(?:instructions|cycles|branches|branch-misses|cache-references|cache-misses)\b/m]) { const i = stderr.search(re); if (i >= 0 && i < cut) cut = i; }
  return { stats: s, clean: stderr.slice(0, cut) };
}
function wrapCommand(cmd, args) {
  let c = cmd, a = args;
  if (caps.perf) { a = ['stat', '-x,', '-e', 'instructions,cycles,branches,branch-misses,cache-references,cache-misses', '--', c, ...a]; c = 'perf'; }
  if (caps.time === 'mac') return { cmd: '/usr/bin/time', args: ['-l', c, ...a], wrapped: true };
  if (caps.time === 'gnu') return { cmd: '/usr/bin/time', args: ['-v', c, ...a], wrapped: true };
  return { cmd: c, args: a, wrapped: caps.perf };
}

/* ---------------- execution pipeline ---------------- */
const gates = new Map();
const waitGo = (id) => new Promise((res) => { gates.set(id, res); setTimeout(() => { gates.delete(id); res(); }, 30000); });
let nextId = 1, running = 0;

async function prepare(lang, code, dir, send) {
  const spec = LANGS[lang]; const ext = spec.ext; let file = path.join(dir, `main.${ext}`);
  const fail = (msg) => { send({ type: 'stderr', text: msg }); send({ type: 'exit', code: 1, compileError: true }); return null; };
  const ir = (text, map) => send({ type: 'ir', label: spec.irLabel, text, map: map || null });
  const exe = path.join(dir, 'a.out');
  const env = { ...scrubbedEnv(), GOCACHE: path.join(dir, '.gocache'), GOPATH: path.join(dir, '.gopath'), GO111MODULE: 'off' };
  switch (lang) {
    case 'python': {
      fs.writeFileSync(file, code);
      const d = await runCapture('python3', ['-I', '-c', 'import dis,sys;dis.dis(compile(open(sys.argv[1]).read(),"main","exec"))', file]);
      if (d.code !== 0) return fail(d.err);
      ir(clip(d.out, 300)); return { cmd: 'python3', args: ['-I', '-u', file] };
    }
    case 'javascript': case 'typescript': {
      fs.writeFileSync(file, code);
      const flags = lang === 'typescript' ? ['--experimental-strip-types', '--no-warnings'] : [];
      if (lang === 'javascript') { const chk = await runCapture('node', ['--check', file]); if (chk.code !== 0) return fail(chk.err); }
      // V8 only emits bytecode when code first runs, so this dump executes the program briefly.
      // Cap it to a short slice (partial output is fine) to limit double-execution and side effects.
      const b = await runCapture('node', [...flags, '--print-bytecode', '--print-bytecode-filter=*', file], { cwd: dir, timeoutMs: 1200 });
      if (/SyntaxError|TypeScript|ERR_UNSUPPORTED/.test(b.err) && !/\[generated bytecode/.test(b.out)) return fail(b.err);
      const blocks = b.out.split(/\n(?=\[generated bytecode)/).filter((x) => /main\.(js|ts)/.test(x) && !/node:internal/.test(x));
      ir(clip(blocks.length ? blocks.slice(0, 6).join('\n') : b.out, 300)); return { cmd: 'node', args: [...flags, file] };
    }
    case 'c': case 'cpp': {
      fs.writeFileSync(file, code); const cc = lang === 'c' ? 'cc' : 'c++';
      const s = await runCapture(cc, ['-S', '-O0', '-g', '-fno-asynchronous-unwind-tables', '-o', '-', file], { cwd: dir });
      if (s.code !== 0) return fail(s.err);
      const a = cleanAsm(s.out, ext); ir(a.text, a.map);
      const c = await runCapture(cc, ['-O0', '-o', exe, file], { cwd: dir }); if (c.code !== 0) return fail(c.err);
      return { cmd: exe, args: [] };
    }
    case 'rust': {
      fs.writeFileSync(file, code);
      const s = await runCapture('rustc', ['--emit', 'asm', '-g', '-C', 'opt-level=0', '-o', path.join(dir, 'o.s'), file], { cwd: dir });
      if (s.code !== 0) return fail(s.err);
      const a = cleanAsm(fs.readFileSync(path.join(dir, 'o.s'), 'utf8'), ext); ir(a.text, a.map);
      const c = await runCapture('rustc', ['-C', 'opt-level=0', '-o', exe, file], { cwd: dir }); if (c.code !== 0) return fail(c.err);
      return { cmd: exe, args: [] };
    }
    case 'go': {
      fs.writeFileSync(file, code);
      const c = await runCapture('go', ['build', '-gcflags=-N -l', '-o', exe, file], { cwd: dir, env }); if (c.code !== 0) return fail(c.err);
      const d = await runCapture('go', ['tool', 'objdump', '-s', '^main\\.', exe], { cwd: dir, env });
      const a = parseGoObjdump(d.out); ir(a.text, a.map); return { cmd: exe, args: [] };
    }
    case 'java': {
      const m = code.match(/public\s+(?:final\s+)?class\s+(\w+)/) || code.match(/class\s+(\w+)/); const cls = m ? m[1] : 'Main';
      file = path.join(dir, `${cls}.java`); fs.writeFileSync(file, code);
      const c = await runCapture('javac', [file], { cwd: dir }); if (c.code !== 0) return fail(c.err);
      const p = await runCapture('javap', ['-c', '-p', '-cp', dir, cls]); ir(clip(p.out, 300));
      return { cmd: 'java', args: ['-cp', dir, cls] };
    }
    case 'ruby': {
      fs.writeFileSync(file, code);
      const d = await runCapture('ruby', ['--dump=insns', file]); if (d.code !== 0) return fail(d.err);
      ir(clip(d.out, 300)); return { cmd: 'ruby', args: [file] };
    }
    case 'php': {
      fs.writeFileSync(file, code);
      const c = await runCapture('php', ['-l', file]); if (c.code !== 0) return fail(c.out + c.err);
      ir('(Zend opcodes are produced in memory at run time; enable the vld extension to dump them)\n' + code.split('\n').map((l) => '  ' + l).join('\n'));
      return { cmd: 'php', args: [file] };
    }
    case 'perl': {
      fs.writeFileSync(file, code);
      const d = await runCapture('perl', ['-MO=Concise', file]); // compiles only; op tree is printed on stdout
      if (d.code !== 0 || /syntax error|Can't locate|Global symbol/.test(d.err)) return fail(d.err);
      ir(clip(d.out || d.err, 300)); return { cmd: 'perl', args: [file] };
    }
    case 'lua': {
      fs.writeFileSync(file, code);
      const d = await runCapture('luac', ['-l', '-l', '-p', file]);
      if (d.code !== 0) return fail(d.err);
      const l = await runCapture('luac', ['-l', '-l', '-o', path.join(dir, 'out.luac'), file]); ir(clip(l.out, 300));
      const runner = (await runCapture('sh', ['-c', 'command -v lua || command -v lua5.4 || command -v luajit'])).out.trim().split('\n')[0] || 'lua';
      return { cmd: runner, args: [file] };
    }
    case 'swift': {
      fs.writeFileSync(file, code);
      const s = await runCapture('swiftc', ['-Onone', '-g', '-emit-assembly', file, '-o', '-'], { cwd: dir });
      if (s.code !== 0) return fail(s.err);
      const a = cleanAsm(s.out, ext); ir(a.text, a.map);
      const c = await runCapture('swiftc', ['-Onone', file, '-o', exe], { cwd: dir }); if (c.code !== 0) return fail(c.err);
      return { cmd: exe, args: [] };
    }
    case 'fortran': {
      fs.writeFileSync(file, code);
      const s = await runCapture('gfortran', ['-S', '-O0', '-g', '-fno-asynchronous-unwind-tables', '-o', '-', file], { cwd: dir });
      if (s.code !== 0) return fail(s.err);
      const a = cleanAsm(s.out, ext); ir(a.text, a.map);
      const c = await runCapture('gfortran', ['-O0', '-o', exe, file], { cwd: dir }); if (c.code !== 0) return fail(c.err);
      return { cmd: exe, args: [] };
    }
    default:
      fs.writeFileSync(file, code); ir(code); return { cmd: 'bash', args: [file] };
  }
}

async function execute(lang, code, stdin, send, aborted) {
  const id = String(nextId++);
  if (!LANGS[lang]) { send({ type: 'note', text: `Unknown language "${lang}".` }); send({ type: 'exit', code: null, simulated: true }); return; }
  if (!(await hasTool(lang))) { send({ type: 'note', text: `${LANGS[lang].tool} is not installed on this machine — showing the generic pipeline only.` }); send({ type: 'exit', code: null, simulated: true }); return; }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'c2c-'));
  try {
    send({ type: 'stage', name: 'compile', state: 'start' });
    const prep = await prepare(lang, code, dir, send);
    if (!prep) return;
    send({ type: 'stage', name: 'compile', state: 'done' });
    send({ type: 'ready', id });          // hold the process until the diagram reaches the OS stage
    await waitGo(id);
    if (aborted()) return;

    const w = wrapCommand(prep.cmd, prep.args);
    const t0 = process.hrtime.bigint();
    const child = spawn(w.cmd, w.args, { cwd: dir, env: scrubbedEnv(), stdio: [stdin ? 'pipe' : 'ignore', 'pipe', 'pipe'], detached: true });
    // close after writing so reads hit end-of-input; a program that never reads just breaks the pipe
    if (stdin) { child.stdin.on('error', () => {}); child.stdin.end(stdin); }
    const killTree = () => { try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch { /* gone */ } } };
    send({ type: 'spawn', pid: child.pid, cmd: [prep.cmd, ...prep.args].map((x) => path.basename(x)).join(' ') });
    let stderrAll = '', outBytes = 0, finished = false;
    const onOut = (kind) => (d) => {
      outBytes += d.length;
      if (outBytes > MAX_OUT) { if (outBytes - d.length <= MAX_OUT) send({ type: 'note', text: `Output exceeded ${MAX_OUT / 1024} KB — process killed.` }); killTree(); return; }
      if (kind === 'out') send({ type: 'stdout', text: d.toString() }); else if (w.wrapped) stderrAll += d; else send({ type: 'stderr', text: d.toString() });
    };
    child.stdout.on('data', onOut('out')); child.stderr.on('data', onOut('err'));
    const killer = setTimeout(() => { send({ type: 'note', text: `Timed out after ${TIMEOUT_MS / 1000}s — killed.` }); killTree(); }, TIMEOUT_MS);
    let peakRss = 0, peakCpu = 0;
    const loop = (async () => {
      while (!finished && !aborted()) {
        const s = await sampleTree(child.pid);
        if (s && !finished) { peakRss = Math.max(peakRss, s.rssKB); peakCpu = Math.max(peakCpu, s.cpu); send({ type: 'proc', t: Number(process.hrtime.bigint() - t0) / 1e6, cpu: s.cpu, rssKB: s.rssKB, procs: s.procs }); }
        await new Promise((r) => setTimeout(r, 60));
      }
    })();
    const poll = setInterval(() => { if (aborted()) killTree(); }, 200);
    const code2 = await new Promise((res) => child.on('close', (c) => res(c == null ? 128 : c)));
    finished = true; clearTimeout(killer); clearInterval(poll); await loop; killTree();
    let stats = {};
    if (w.wrapped) { const p = parseCounters(stderrAll); stats = p.stats; if (p.clean.trim()) send({ type: 'stderr', text: p.clean }); }
    send({ type: 'exit', code: code2, wallMs: Number(process.hrtime.bigint() - t0) / 1e6, stats, peakRss, peakCpu });
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

/* ---------------- system metrics (ambient live feel) ---------------- */
let prevCpu = os.cpus().map((c) => ({ ...c.times }));
function sysMetrics() {
  const cur = os.cpus();
  const per = cur.map((c, i) => { const p = prevCpu[i], t = c.times, d = (k) => t[k] - p[k]; const total = d('user') + d('nice') + d('sys') + d('idle') + d('irq'); return total ? Math.round(100 * (1 - d('idle') / total)) : 0; });
  prevCpu = cur.map((c) => ({ ...c.times }));
  return { type: 'sys', cores: per, model: cur[0] && cur[0].model, load: os.loadavg()[0], memTotal: os.totalmem(), memFree: os.freemem(), arch: os.arch(), platform: os.platform() };
}

/* ---------------- http ---------------- */
let actualPort = PORT;
const hits = new Map();
function rateLimited(ip) {
  const now = Date.now(), arr = (hits.get(ip) || []).filter((t) => now - t < 60000);
  arr.push(now); hits.set(ip, arr); return arr.length > RATE_PER_MIN;
}
function hostOk(req) {
  const h = (req.headers.host || '').toLowerCase();
  if (PUBLIC) return ALLOWED_HOSTS.size === 0 || ALLOWED_HOSTS.has(h);
  return h === `127.0.0.1:${actualPort}` || h === `localhost:${actualPort}`;
}
function postOk(req) {
  if (req.headers['x-c2c'] !== '1') return false;            // forces a CORS preflight for cross-origin pages
  const o = req.headers.origin; if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch { return false; }
}
const STATIC = { '/': ['index.html', 'text/html; charset=utf-8'], '/index.html': ['index.html', 'text/html; charset=utf-8'], '/lib.js': ['lib.js', 'text/javascript; charset=utf-8'], '/favicon.svg': ['favicon.svg', 'image/svg+xml'] };
// The page is self-contained: it loads nothing from other sites and may only talk to this server.
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const SEC = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': CSP };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if (!hostOk(req)) { res.writeHead(403, SEC); return res.end('forbidden host'); }
  if (req.method === 'GET' && STATIC[url.pathname]) {
    const [f, type] = STATIC[url.pathname];
    try { const data = fs.readFileSync(path.join(__dirname, 'public', f)); res.writeHead(200, { ...SEC, 'Content-Type': type, 'Cache-Control': 'no-cache' }); return res.end(data); }
    catch { res.writeHead(404); return res.end('not found'); }
  }
  if (req.method === 'GET' && url.pathname === '/api/info') {
    const tools = {}; for (const l of Object.keys(LANGS)) tools[l] = await hasTool(l);
    res.writeHead(200, { ...SEC, 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ version: VERSION, mode: PUBLIC ? 'public-sandboxed' : 'local', sandboxed: SANDBOXED, platform: process.platform, arch: process.arch, timeoutMs: TIMEOUT_MS, counters: caps.perf ? 'perf' : caps.time === 'mac' ? 'time -l' : caps.time === 'gnu' ? 'time -v' : 'none', tools }));
  }
  if (req.method === 'GET' && url.pathname === '/api/sys') {
    res.writeHead(200, { ...SEC, 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
    const iv = setInterval(() => res.write(`data: ${JSON.stringify(sysMetrics())}\n\n`), 400);
    req.on('close', () => clearInterval(iv)); return;
  }
  if (req.method === 'POST' && (url.pathname === '/api/run' || url.pathname === '/api/go')) {
    if (!postOk(req)) { res.writeHead(403, SEC); return res.end('forbidden origin'); }
    if (url.pathname === '/api/go') { const g = gates.get(url.searchParams.get('id')); if (g) { gates.delete(url.searchParams.get('id')); g(); } res.writeHead(204); return res.end(); }
    const ip = req.socket.remoteAddress || '?';
    if (rateLimited(ip)) { res.writeHead(429, SEC); return res.end('rate limit — slow down'); }
    if (running >= MAX_CONCURRENT) { res.writeHead(503, SEC); return res.end('server busy — try again in a few seconds'); }
    let body = '', tooBig = false;
    req.on('data', (d) => { body += d; if (body.length > MAX_CODE + MAX_STDIN + 1000) { tooBig = true; req.destroy(); } });
    req.on('end', async () => {
      if (tooBig) return;
      let lang, code, stdin; try { ({ lang, code, stdin } = JSON.parse(body)); } catch { res.writeHead(400, SEC); return res.end('bad json'); }
      code = String(code || ''); if (code.length > MAX_CODE) { res.writeHead(413, SEC); return res.end('code too large'); }
      stdin = String(stdin || ''); if (stdin.length > MAX_STDIN) { res.writeHead(413, SEC); return res.end('input too large'); }
      res.writeHead(200, { ...SEC, 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-cache' });
      let gone = false; res.on('close', () => (gone = true));
      const send = (o) => { if (!gone) res.write(JSON.stringify(o) + '\n'); };
      running++;
      try { await execute(String(lang), code, stdin, send, () => gone); }
      catch (e) { send({ type: 'stderr', text: String((e && e.stack) || e) }); send({ type: 'exit', code: -1 }); }
      finally { running--; res.end(); }
    });
    return;
  }
  res.writeHead(404, SEC); res.end('not found');
});

if (require.main === module) {
  if (!Number.isInteger(PORT) || PORT < 0 || PORT > 65535) { console.error(`PORT must be a whole number from 0 to 65535 (got "${process.env.PORT}"). Use PORT=0 for any free port.`); process.exit(1); }
  server.on('error', (e) => {
    console.error(e.code === 'EADDRINUSE' ? `Port ${PORT} is already in use. Stop the other program, or start this one on another port, for example: PORT=4400 node server.js` : `Could not start the server: ${e.message}`);
    process.exit(1);
  });
  detectCaps().then(() => server.listen(PORT, HOST, () => {
    actualPort = server.address().port;
    console.log(`Code→CPU live tracer v${VERSION} listening on http://${HOST}:${actualPort}  [${PUBLIC ? 'PUBLIC sandboxed' : 'local'} · counters: ${caps.perf ? 'perf' : caps.time || 'none'}]`);
    if (!PUBLIC) console.log('Note: pasted code runs with YOUR user permissions. Only run code you trust.');
  }));
}
module.exports = { server, cleanAsm, parseCounters, parseGoObjdump };
