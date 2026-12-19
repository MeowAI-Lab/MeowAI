FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund

FROM node:22-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV HOSTNAME=0.0.0.0
ENV PORT=3000
RUN addgroup -S meow && adduser -S meow -G meow
COPY --from=builder --chown=meow:meow /app/.next/standalone ./
COPY --from=builder --chown=meow:meow /app/.next/static ./.next/static
COPY --from=builder --chown=meow:meow /app/sandbox-proxy ./sandbox-proxy
USER meow
EXPOSE 3000 3001
CMD ["node", "server.js"]
