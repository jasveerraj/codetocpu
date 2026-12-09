# Contributing

    npm test        # node:test, zero dependencies. Tests for missing toolchains are skipped.
    node server.js  # http://127.0.0.1:4317

## Adding a language (≈ 30 lines)
1. `public/lib.js` — add it to `LN`, `ENV` (kind: `interp` | `jit` | `native`), and a `RULES` entry for auto-detection.
   Add a snippet to `test/lib.test.js` (the detection test iterates over every language).
2. `server.js` — add a `LANGS` entry (tool + version-check args) and a `case` in `prepare()` that
   (a) validates/compiles, (b) calls `ir(text, optionalSourceLineMap)` with the **real** lowered form, (c) returns `{cmd, args}`.
3. `public/lib.js` `extractInstrs` — if the lowered text has a new format, add one regex (paste real tool output into a test!).
4. Add the language to `MATRIX` in `test/server.test.js` and a sample `<script type="text/plain" id="s-<lang>">` in `public/index.html`.

## Principles
- **Real vs illustrative must stay honest.** Anything measured is labelled real; anything simulated is labelled illustrative.
- Zero runtime dependencies. One command to start.
- Security changes need a test (see the `security:` tests).

## Good first issues
- Linux `perf stat` verification on real hardware (parsers are unit-tested with fixtures; the live path needs eyes on a Linux box).
- Windows support (`time`/`ps` equivalents; `Get-Process` sampling).
- Real tokenizer/parser output per language (tree-sitter in WASM) instead of the heuristic AST.
- Optional in-browser runners (Pyodide / QuickJS-WASM) so a hosted demo needs no server-side execution.
