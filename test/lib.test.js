const test = require('node:test');
const assert = require('node:assert');
const C = require('../public/lib.js');

const SNIPPETS = {
  python: 'def f(n):\n    return n\nprint(f(2))',
  javascript: 'const a = [1,2];\nconsole.log(a.map(x => x * 2));',
  typescript: 'interface P { x: number }\nconst p: P = { x: 1 };\nconsole.log(p.x);',
  c: '#include <stdio.h>\nint main(void){ printf("hi\\n"); return 0; }',
  cpp: '#include <iostream>\nint main(){ std::cout << 1; }',
  rust: 'fn main() {\n    let mut x = 1;\n    println!("{}", x);\n}',
  go: 'package main\nimport "fmt"\nfunc main() { x := 1; fmt.Println(x) }',
  java: 'public class Main { public static void main(String[] a) { System.out.println(1); } }',
  swift: 'import Foundation\nstruct P { var x: Int }\nfunc f(_ a: P) -> Int {\n  return a.x\n}\nlet v: [Int] = [1]',
  fortran: 'program main\n  implicit none\n  integer :: i\n  print *, 42\nend program main',
  ruby: 'words = %w[a b]\nwords.each do |w|\n  puts w\nend',
  php: '<?php\n$x = 1;\necho $x;',
  perl: 'use strict;\nmy $x = 1;\nprint "$x\\n";',
  lua: 'local t = {}\nfor i, v in ipairs(t) do print(v) end',
  bash: '#!/bin/bash\necho "hi $USER"',
};

test('detect: identifies every supported language', () => {
  for (const [lang, src] of Object.entries(SNIPPETS)) assert.strictEqual(C.detect(src), lang, `expected ${lang}`);
});
test('detect: short beginner snippets', () => {
  const cases = {
    python: ['print("hi")', 'name=input()\nprint("hi "+name)', 'n = int(input())\nprint(n*2)', 'x = 5\nfor i in range(x):\n    print(i)'],
    javascript: ['console.log(1)', 'const a = [1,2].map(x => x*2)', 'let x = 1;\nconsole.log(x)'],
    typescript: ['const x: number = 5\nconsole.log(x)'],
    c: ['int main(){return 0;}'],
    cpp: ['#include <iostream>\nint main(){std::cout<<1;}'],
    rust: ['fn main(){println!("x");}'],
    go: ['package main\nfunc main(){}'],
    java: ['public class Main{public static void main(String[] a){System.out.println(1);}}'],
    ruby: ['puts 1', 'name = gets.chomp\nputs "hi #{name}"'],
    php: ['<?php echo 1;', '$x = 2;\necho $x;'],
    perl: ['my $x = <STDIN>;\nprint $x;'],
    lua: ['for i=1,3 do print(i) end', 'local x = io.read()\nprint(x)'],
    bash: ['echo hi', 'echo "hello world"', 'read name\necho "hi $name"'],
    swift: ['let n = Int(readLine()!)!\nprint(n*2)', 'let x = 5\nprint(x)'],
    fortran: ['program main\n print *, 1\nend program main'],
  };
  assert.deepStrictEqual(Object.keys(cases).sort(), [...C.LANGS].sort());
  for (const [lang, list] of Object.entries(cases)) for (const src of list) assert.strictEqual(C.detect(src), lang, `${lang}: ${JSON.stringify(src)}`);
});
test('detect: empty / gibberish returns null', () => {
  assert.strictEqual(C.detect(''), null);
  assert.strictEqual(C.detect('   \n  '), null);
  assert.strictEqual(C.detect('hello there'), null);
});
test('lex: classifies tokens and skips comments', () => {
  const t = C.lex('x = 42 // note\nprint("hi")');
  assert.deepStrictEqual(t.map((k) => k.c), ['id', 'op', 'nu', 'id', 'pu', 'st', 'pu']);
  assert.strictEqual(t[3].line, 2);
});
test('lex: #include is not treated as a comment but # comments are', () => {
  assert.ok(C.lex('#include <stdio.h>').length > 1);
  assert.strictEqual(C.lex('# just a comment').length, 0);
});
test('buildAST: recognises common statement kinds', () => {
  const src = 'def f(n):\n    return n\nx = 1\nfor i in r:\n    f(i)';
  const kinds = C.buildAST(src, C.lex(src)).map((r) => r.kind);
  assert.deepStrictEqual(kinds, ['FuncDef', 'Return', 'Assign', 'Loop', 'Call']);
});
test('extractInstrs: CPython dis', () => {
  const dis = '  1           0 LOAD_CONST               0 (1)\n              2 STORE_NAME               0 (x)';
  const i = C.extractInstrs(dis);
  assert.deepStrictEqual(i.map((x) => x.op), ['LOAD_CONST', 'STORE_NAME']);
  assert.strictEqual(i[0].src, 1);
});
test('extractInstrs: assembly uses the source-line map', () => {
  const i = C.extractInstrs('_main:\n  mov w0, #1\n  ret', { asm: true, map: [null, 7, 8] });
  assert.deepStrictEqual(i.map((x) => [x.op, x.src]), [['mov', 7], ['ret', 8]]);
});
test('extractInstrs: javap, YARV, Lua, Perl Concise', () => {
  assert.strictEqual(C.extractInstrs('   0: iconst_1')[0].op, 'iconst_1');
  assert.strictEqual(C.extractInstrs('0000 putself   ( 1)[Li]')[0].op, 'putself');
  assert.strictEqual(C.extractInstrs('\t4\t[2]\tLOADI    \t1 1')[0].op, 'LOADI');
  assert.strictEqual(C.extractInstrs('2     <;> nextstate(main 1 x.pl:1) v:{ ->3')[0].op, 'nextstate');
});
test('opMix counts opcodes', () => {
  assert.deepStrictEqual(C.opMix([{ op: 'A' }, { op: 'B' }, { op: 'A' }]), [['A', 2], ['B', 1]]);
});
test('share links round-trip unicode', () => {
  const code = 'print("héllo → 世界")\n';
  assert.deepStrictEqual(C.decodeShare(C.encodeShare(code, 'python')), { code, lang: 'python', stdin: '' });
  assert.deepStrictEqual(C.decodeShare(C.encodeShare(code, 'python', '3\nhé\n')), { code, lang: 'python', stdin: '3\nhé\n' });
  assert.strictEqual(C.decodeShare('%%%not-base64'), null);
});
