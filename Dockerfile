# Sandboxed image for hosting Code→CPU publicly. The container IS the sandbox:
# run it with the hardening flags in README (read-only rootfs, no capabilities, memory/pid limits).
FROM node:22-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 gcc g++ gfortran libc6-dev rustc golang-go ruby php-cli perl lua5.4 \
      default-jdk-headless time procps binutils ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json server.js ./
COPY public ./public

# Tells server.js it is allowed to bind 0.0.0.0 and enables rate limiting.
ENV C2C_PUBLIC=1 C2C_SANDBOXED=1 PORT=4317 NODE_ENV=production

RUN useradd --create-home --uid 10001 runner
USER runner
EXPOSE 4317
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:4317/api/info').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server.js"]
