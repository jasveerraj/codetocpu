# Security

Code→CPU **executes the code you paste**. That is its purpose, and it is inherently dangerous.

## Local mode (default)
- Binds to `127.0.0.1` only.
- Rejects requests whose `Host` header isn't `127.0.0.1:<port>`/`localhost:<port>` (DNS-rebinding defence).
- State-changing requests need a custom `X-C2C` header and a same-origin `Origin` (CSRF defence: a malicious web page you visit
  cannot make your browser POST code to the local server).
- Every response carries a Content-Security-Policy: the page loads nothing from other sites, talks only to its own server and cannot be put in a frame.
- Code that arrives in a share link is only shown, never run automatically: another site could link to your local server.
- Programs run **with your user permissions**. Only run code you trust. Environment variables that look like secrets
  (`*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*AUTH*`, `*COOKIE*`…) are removed from the child's environment.
- Limits: 10 s wall-clock timeout (kills the whole process group), 64 KB output cap, 100 KB source cap.

## Public hosting
Never expose local mode to a network. For hosting, use the provided Docker image:
`C2C_PUBLIC=1` refuses to start unless `C2C_SANDBOXED=1`, which only the Dockerfile sets. The container should be run with
`--read-only --cap-drop ALL --security-opt no-new-privileges --memory --pids-limit` (see `docker-compose.yml`) and adds
rate limiting (default 12 runs/min/IP) and a concurrency cap.

**Known limitation:** a container does not block outbound network access. Run it on a network with egress filtering,
and set `C2C_ALLOWED_HOSTS`. For stronger isolation use gVisor/Firecracker, or a dedicated disposable VM.

## Reporting a vulnerability
Please open a private security advisory on the GitHub repository rather than a public issue.
