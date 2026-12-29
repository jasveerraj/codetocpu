# Code → CPU

**Paste code. Watch it become instructions. See what your CPU actually did.**

A zero-dependency live tracer that takes any snippet from source text all the way to silicon — and measures it on the way.

```
source → lexer → parser → real bytecode / assembly → OS (execve, mmap, write) → CPU pipeline
                                                         ▲ and live process CPU, memory, hardware counters ▲
```

![Code → CPU overview](docs/overview.png)

<details><summary>Native assembly mapped back to source (Swift)</summary>

![Swift trace](docs/swift.png)

</details>

## Quick start

```bash
git clone https://github.com/jasveerraj/codetocpu && cd codetocpu
node server.js          # Node ≥ 20 — nothing to install
# open http://127.0.0.1:4317
```

Paste code (language is auto-detected) and press **Run & trace** (`Ctrl/Cmd+Enter`). `Tab` indents in the editor; press `Esc` first to move on to the next control with the keyboard.

## Features

| | |
|---|---|
| **15 languages** | Python · JavaScript · TypeScript · C · C++ · Rust · Go · Java · Ruby · PHP · Perl · Lua · Bash · Swift · Fortran — whichever toolchains you have installed |
| **Real lowered code** | CPython `dis`, V8 Ignition, JVM `javap`, YARV, Lua VM, Perl op tree, and real **assembly for C/C++/Rust/Go/Swift/Fortran mapped back to your source lines** (highlight follows execution) |
| **Real measurements** | process CPU + RSS sampled ~16×/s, stdout/stderr, wall time. Hardware counters: instructions, cycles, IPC (macOS `time -l`); + branch/cache misses with Linux `perf` |
| **Learn mode** | plain-English narration of every stage, tuned to interpreted / JIT / native languages |
| **Debugger controls** | Pause, **Step one instruction**, 0.25×–4× speed |
| **Compare** | run history with bars: same algorithm in different languages, side by side; CSV export |
| **Keeps your draft** | the code in the editor (and a manually chosen language) survives reloads; share links still take priority |
| **Program input** | a **stdin** box feeds `input()`, `scanf`, `Scanner` and friends (up to 64 KB; included in share links when not empty) |
| **Share & export** | permalink containing your code (`#c=…`; opening one never runs it, you press Run), JSON report of a run |
| **Safe by design** | see [SECURITY.md](SECURITY.md): Host/Origin/CSRF checks, secret-scrubbed env, timeouts, output caps, Docker sandbox for hosting |

## What's real vs. illustrative

| Real (produced or measured on your machine) | Illustrative (simulated, labelled in the UI) |
|---|---|
| compiler/VM output (bytecode, assembly) and its source-line mapping | register values |
| stdout / stderr, exit code, wall time | L1/L2/RAM hit outcomes |
| process CPU %, RSS, page faults, context switches | branch prediction (unless `perf` supplies real numbers) |
| instructions / cycles / IPC (macOS), + branch & cache misses (Linux perf) | the syscall list before `write`/`exit` is scripted |
| | token chips & AST (heuristic, language-agnostic approximation) |

The CPU stage replays the **real instruction stream** through an animated pipeline; it does not trace actual hardware execution.

## Hosting it publicly (safely)

```bash
docker compose up --build        # hardened: read-only fs, no capabilities, memory/pid limits, rate limiting
```
Never expose `node server.js` itself to a network. Details and the known network-egress limitation: [SECURITY.md](SECURITY.md).

## Configuration

| env var | default | |
|---|---|---|
| `PORT` | `4317` | `0` = random |
| `C2C_TIMEOUT_MS` | `10000` | per-run wall-clock limit |
| `C2C_PUBLIC` / `C2C_SANDBOXED` | off | public bind; refuses to start unless sandboxed |
| `C2C_RATE_PER_MIN`, `C2C_MAX_CONCURRENT` | 1000/3 local, 12/4 public | |
| `C2C_ALLOWED_HOSTS` | any (public mode) | comma-separated `Host` allow-list |

## Develop

```bash
npm test      # unit + integration + security tests (node:test, no deps)
```
See [CONTRIBUTING.md](CONTRIBUTING.md) — adding a language is ~30 lines.

## Platform support
macOS ✔ (primary) · Linux ✔ (GNU `time -v`, optional `perf`; parsers unit-tested, CI-verified) · Windows ✘ (WSL works).

MIT licensed.
