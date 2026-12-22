FROM node:24-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci --no-audit --no-fund

FROM node:24-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ARG NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN=http://127.0.0.1:3001
ENV NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN=$NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN
RUN npm run build

FROM node:24-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV HOSTNAME=0.0.0.0
ENV PORT=3000
RUN addgroup -g 10001 -S meow && adduser -u 10001 -S meow -G meow && mkdir -p /data && chown 10001:10001 /data
COPY --from=builder --chown=10001:10001 /app/.next/standalone ./
COPY --from=builder --chown=10001:10001 /app/.next/static ./.next/static
COPY --from=builder --chown=10001:10001 /app/sandbox-proxy ./sandbox-proxy
USER 10001:10001
EXPOSE 3000 3001
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "const isSandbox = process.env.MEOWCONSOLE_PROCESS_ROLE === 'sandbox-proxy'; const url = isSandbox ? 'http://127.0.0.1:' + (process.env.SANDBOX_PROXY_PORT || '3001') + '/healthz' : 'http://127.0.0.1:' + (process.env.PORT || '3000') + '/api/ops/health'; fetch(url).then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"
CMD ["node", "server.js"]
