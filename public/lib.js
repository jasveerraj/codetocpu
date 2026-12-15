/* Shared, dependency-free logic used by the dashboard AND the test-suite.
   Works in the browser (window.C2C) and in Node (require). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.C2C = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const LN = {
    python: 'Python', javascript: 'JavaScript', typescript: 'TypeScript', c: 'C', cpp: 'C++', rust: 'Rust',
    go: 'Go', java: 'Java', ruby: 'Ruby', php: 'PHP', perl: 'Perl', lua: 'Lua', bash: 'Bash',
    swift: 'Swift', fortran: 'Fortran',
  };
  const LANGS = Object.keys(LN);

  // kind: interp (bytecode VM) | jit (VM + JIT) | native (machine code, ahead of time)
  const ENV = {
    python: { front: 'CPython compiler', lower: 'bytecode', rt: 'CPython VM (ceval loop)', kind: 'interp' },
    javascript: { front: 'V8 parser', lower: 'Ignition bytecode', rt: 'V8 interpreter → TurboFan JIT', kind: 'jit' },
    typescript: { front: 'type-stripper + V8 parser', lower: 'Ignition bytecode', rt: 'V8 interpreter → TurboFan JIT', kind: 'jit' },
    c: { front: 'clang front-end', lower: 'machine assembly', rt: 'native process', kind: 'native' },
    cpp: { front: 'clang++ front-end', lower: 'machine assembly', rt: 'native process', kind: 'native' },
    rust: { front: 'rustc (HIR → MIR → LLVM)', lower: 'machine assembly', rt: 'native process', kind: 'native' },
    go: { front: 'Go compiler', lower: 'machine assembly', rt: 'native process + Go scheduler', kind: 'native' },
    java: { front: 'javac', lower: 'JVM bytecode', rt: 'HotSpot JVM (interpreter + C1/C2 JIT)', kind: 'jit' },
    ruby: { front: 'Ruby parser', lower: 'YARV bytecode', rt: 'YARV VM', kind: 'interp' },
    php: { front: 'Zend compiler', lower: 'Zend opcodes', rt: 'Zend VM', kind: 'interp' },
    perl: { front: 'Perl parser', lower: 'op tree', rt: 'Perl runloop', kind: 'interp' },
    lua: { front: 'Lua compiler', lower: 'Lua VM bytecode', rt: 'Lua VM', kind: 'interp' },
    swift: { front: 'swiftc (SIL → LLVM)', lower: 'machine assembly', rt: 'native process + Swift runtime', kind: 'native' },
    fortran: { front: 'gfortran front-end', lower: 'machine assembly', rt: 'native process', kind: 'native' },
    bash: { front: 'shell parser', lower: 'command tree', rt: 'bash interpreter', kind: 'interp' },
  };

  /* ---------------- language detection ---------------- */
  const RULES = {
    python: [[/^\s*def\s+\w+\(.*\)\s*(->.*)?:/m, 5], [/^\s*(import|from)\s+\w+/m, 2], [/\bprint\(/, 1], [/:\s*$/m, 1], [/\brange\(/, 2], [/^\s*print\(/m, 1], [/\binput\(\s*[)"']/, 2], [/\belif\b|\bNone\b|\bTrue\b|\bself\b/, 2], [/f"[^"]*\{/, 2]],
    javascript: [[/\b(const|let|var)\s+\w+/, 3], [/=>/, 2], [/console\.log/, 5], [/\bfunction\b/, 2], [/require\(|import .* from/, 2], [/===/, 2]],
    typescript: [[/:\s*(string|number|boolean|void|any|unknown)\b/, 4], [/\binterface\s+\w+\s*\{/, 5], [/\bas\s+(string|number|const|any)\b/, 3], [/\btype\s+\w+\s*=/, 4], [/<\w+(\[\])?>\(/, 1]],
    c: [[/#include\s*<std(io|lib)\.h>/, 5], [/\bint\s+main\s*\(/, 3], [/\bprintf\s*\(/, 3], [/\b(malloc|free|sizeof)\b/, 2]],
    cpp: [[/#include\s*<(iostream|vector|string|map|algorithm)>/, 8], [/std::/, 5], [/\bcout\b|\bcin\b/, 3], [/\btemplate\s*</, 3], [/\bnamespace\b/, 2]],
    rust: [[/\bfn\s+\w+/, 4], [/\blet\s+mut\b/, 4], [/println!/, 5], [/\bimpl\b|\bmatch\b|::/, 1], [/->\s*\w+\s*\{/, 2]],
    go: [[/^package\s+main/m, 6], [/\bfunc\s+main\s*\(\)/, 5], [/\bfmt\.Print/, 4], [/:=/, 2], [/\bimport\s+\(/, 2]],
    java: [[/public\s+static\s+void\s+main/, 7], [/System\.out\.print/, 5], [/\bpublic\s+class\b/, 3], [/\bString\[\]/, 2]],
    ruby: [[/\bputs\b/, 3], [/^\s*end\s*$/m, 4], [/\.each\s+do\s*\|/, 4], [/\.times\s*\{/, 4], [/@\w+/, 1], [/%w\[/, 3]],
    php: [[/<\?php/, 9], [/^\s*\$\w+\s*=[^\n]*;\s*$/m, 3], [/^\s*echo\b[^\n]*;\s*$/m, 3]],   // a bare echo is shell
    perl: [[/^use\s+strict/m, 6], [/\bmy\s+[$@%]\w+/, 5], [/^\s*sub\s+\w+\s*\{/m, 4], [/\bprint\s+".*\\n"/, 2], [/=~/, 3]],
    lua: [[/\blocal\s+\w+\s*=/, 4], [/\bfunction\s+\w+\s*\(.*\)\s*$/m, 2], [/\bthen\s*$/m, 2], [/\bend\s*$/m, 1], [/\bipairs\(|\bpairs\(/, 4], [/\.\.\s*["'\w]/, 2], [/\bfor\s+\w+\s*=[^\n]*\bdo\b[^\n]*\bend\b/, 4], [/\bio\.(read|write)\(/, 4]],
    swift: [[/\bimport\s+(Foundation|SwiftUI)\b/, 6], [/\bfunc\s+\w+\(.*\)\s*(->\s*\w+\s*)?\{/, 4], [/\b(let|var)\s+\w+\s*:\s*\[?\w+\]?\s*=/, 4], [/\bguard\b|\bif let\b|\bstruct\s+\w+\s*\{/, 3], [/\bprint\("[^"]*\\\(/, 4], [/\breadLine\(\)/, 6], [/^\s*let\s+\w+\s*=[^;\n]*$[\s\S]*^\s*print\(/m, 4]],
    fortran: [[/^\s*program\s+\w+/im, 8], [/\bimplicit\s+none\b/i, 8], [/^\s*end\s+(program|do|if|subroutine|function)\b/im, 5], [/\binteger\s*(\(.*\))?\s*::/i, 6], [/\bprint\s*\*\s*,/i, 6], [/\bdo\s+\w+\s*=\s*\d+\s*,/i, 4]],
    bash: [[/^#!.*\b(ba|z)?sh\b/, 9], [/\becho\b/, 2], [/\$\{?\w+\}?/, 1], [/\bfi\b|\bdone\b|\bthen\b/, 3], [/^\s*read\s+(-\w+\s+("[^"\n]*"\s+)?)?[A-Za-z_]\w*\s*$/m, 2]],
  };
  function scores(src) {
    const out = {};
    for (const [l, rs] of Object.entries(RULES)) { let s = 0; for (const [re, w] of rs) if (re.test(src)) s += w; out[l] = s; }
    return out;
  }
  function detect(src) {
    if (!src || !src.trim()) return null;
    const sc = scores(src);
    if (sc.typescript >= 4) return 'typescript';          // TS-only syntax beats JS
    if (/^#!.*\bnode\b/.test(src)) return 'javascript';
    let best = null, bs = 0;
    for (const [l, s] of Object.entries(sc)) if (s > bs) { bs = s; best = l; }
    return bs >= 2 ? best : null;
  }

  /* ---------------- lexer (language-agnostic approximation) ---------------- */
  const KW = new Set(('def class return if else elif for while in import from as with try except lambda function const let var new fn mut impl match pub use struct enum ' +
    'int float double char void long short unsigned static public private protected interface extends implements package this null None True False true false echo puts end do then fi done each times ' +
    'func go chan defer range type map select switch case break continue local sub my our elseif nil not and or until repeat').split(' '));
  function lex(src) {
    const re = /(\/\/.*|--.*|#(?!include|define).*|\/\*[\s\S]*?\*\/)|("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`[^`]*`)|(\b\d[\d_]*(?:\.\d+)?\b)|([A-Za-z_$]\w*!?)|(==|!=|<=|>=|\+\+|--|\+=|-=|\*=|\/=|->|=>|::|:=|&&|\|\||>>|<<|[-+*\/%=<>!&|^~?])|([(){}\[\],;:.#@])/g;
    const out = []; let m;
    let last = 0, line = 1;
    while ((m = re.exec(src))) {
      for (let k = last; k < m.index; k++) if (src.charCodeAt(k) === 10) line++;
      last = m.index;
      if (m[1]) continue;
      if (m[2]) out.push({ t: m[2], c: 'st', line });
      else if (m[3]) out.push({ t: m[3], c: 'nu', line });
      else if (m[4]) out.push({ t: m[4], c: KW.has(m[4]) ? 'kw' : 'id', line });
      else if (m[5]) out.push({ t: m[5], c: 'op', line });
      else out.push({ t: m[6], c: 'pu', line });
    }
    return out;
  }

  /* ---------------- mini AST (heuristic, line based) ---------------- */
  const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  function buildAST(src, toks, max = 14) {
    const lines = src.split('\n'), rows = [], byLine = {};
    toks.forEach((t) => (byLine[t.line] = byLine[t.line] || []).push(t));
    for (let i = 0; i < lines.length && rows.length < max; i++) {
      const ts = byLine[i + 1]; if (!ts) continue;
      const f = ts[0].t; let kind = 'Expr';
      const hasParen = ts.some((t) => t.t === '('), hasAssign = ts.some((t) => /^(=|:=)$/.test(t.t));
      if (/^(def|function|fn|func|sub)$/.test(f) || (/^(int|void|long|double|float|static|public)$/.test(f) && hasParen && !hasAssign)) kind = 'FuncDef';
      else if (f === 'class' || f === 'struct' || f === 'interface') kind = 'ClassDef';
      else if (/^(for|while|until|repeat)$/.test(f) || ts.some((t) => t.t === 'for')) kind = 'Loop';
      else if (/^(if|elif|elseif|else|switch|match)$/.test(f)) kind = 'Branch';
      else if (f === 'return') kind = 'Return';
      else if (f === '#' || f === 'import' || f === 'use' || f === 'package') kind = 'Directive';
      else if (ts.some((t) => /^(=|:=|\+=|-=|\*=|\/=)$/.test(t.t))) kind = 'Assign';
      else if (ts.some((t, j) => t.c === 'id' && ts[j + 1] && ts[j + 1].t === '(') || ts.some((t) => t.t === '!')) kind = 'Call';
      const kids = ts.filter((t) => t.c !== 'pu' && t.c !== 'kw').slice(0, 6)
        .map((t) => `<span>${t.c === 'id' ? 'Name' : t.c === 'nu' ? 'Num' : t.c === 'st' ? 'Str' : 'Op'}</span>(${esc(t.t.slice(0, 12))})`).join(' ');
      const lead = lines[i].match(/^\s*/)[0].replace(/\t/g, '    ').length;
      const indent = Math.min(5, Math.floor(lead / (/^\s{2}\S/.test(lines[i]) ? 2 : 4)));
      rows.push({ kind, kids, indent, line: i + 1 });
    }
    return rows;
  }

  /* ---------------- instruction extraction from real lowered code ---------------- */
  // opts.asm: allow free-form assembly lines (native languages); opts.map: asm-line → source-line
  function extractInstrs(text, opts = {}) {
    const out = [], map = opts.map || []; let src = null;
    text.split('\n').forEach((raw, li) => {
      const l = raw.replace(/>>/, '  '); let m;
      const base = { li, src: map[li] || null };
      if ((m = l.match(/^\s*(\d+)?\s+(\d+)\s+([A-Z][A-Z_0-9]+)\s*(.*)$/))) { if (m[1]) src = +m[1]; out.push({ ...base, op: m[3], arg: m[4].replace(/^\d+\s*/, '').slice(0, 26), src }); }       // CPython dis
      else if ((m = l.match(/@\s*\d+\s*:\s*(?:[0-9a-f]{2}\s)+\s*([A-Z]\w+)\s*(.*)$/))) out.push({ ...base, op: m[1], arg: m[2].slice(0, 26) });                                   // V8 Ignition
      else if ((m = l.match(/^\s*\d+:\s+([a-z_0-9]+)\s*(.*)$/))) out.push({ ...base, op: m[1], arg: m[2].slice(0, 26) });                                                          // javap
      else if ((m = l.match(/^\d{4}\s+(\w+)\s*(.*)$/))) out.push({ ...base, op: m[1], arg: m[2].slice(0, 26) });                                                                  // YARV
      else if ((m = l.match(/^\s*\d+\s+\[\d+\]\s+(\w+)\s*(.*)$/))) out.push({ ...base, op: m[1], arg: m[2].slice(0, 26) });                                                              // Lua (luac -l)
      else if ((m = l.match(/^\s*\S+\s+<[^>]+>\s+(\w+)\s*(.*)$/))) out.push({ ...base, op: m[1], arg: m[2].slice(0, 26) });                                                        // Perl Concise
      else if (opts.asm && (m = l.match(/^\s+([A-Za-z][A-Za-z0-9.]*)\s*(.*)$/)) && !/:\s*$/.test(l.trim())) out.push({ ...base, op: m[1], arg: m[2].slice(0, 26) });                // assembly
    });
    return out;
  }
  function synthIR(toks) {
    const ops = ['LOAD', 'STORE', 'ADD', 'CMP', 'JMP', 'CALL', 'MUL', 'RET'];
    return toks.slice(0, 60).map((t, i) => `  ${String(i * 2).padStart(4)}  ${ops[(t.t.length + i) % ops.length]}  ${t.t.slice(0, 16)}`).join('\n');
  }
  function opMix(instrs, top = 6) {
    const c = {}; instrs.forEach((i) => (c[i.op] = (c[i.op] || 0) + 1));
    return Object.entries(c).sort((a, b) => b[1] - a[1]).slice(0, top);
  }

  /* ---------------- share links ---------------- */
  function encodeShare(code, lang, stdin) {
    // stdin is left out when empty, which keeps links short
    const bytes = new TextEncoder().encode(JSON.stringify(stdin ? { c: code, l: lang || null, i: stdin } : { c: code, l: lang || null }));
    let bin = ''; bytes.forEach((b) => (bin += String.fromCharCode(b)));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function decodeShare(s) {
    try {
      const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      const o = JSON.parse(new TextDecoder().decode(bytes));
      return typeof o.c === 'string' ? { code: o.c, lang: LN[o.l] ? o.l : null, stdin: typeof o.i === 'string' ? o.i.slice(0, 65536) : '' } : null;
    } catch { return null; }
  }

  return { LN, LANGS, ENV, RULES, detect, scores, KW, lex, buildAST, extractInstrs, synthIR, opMix, encodeShare, decodeShare, esc };
});
