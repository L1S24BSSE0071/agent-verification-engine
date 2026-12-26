# syntax=docker/dockerfile:1
# Build the SPA, then serve the static bundle with server.mjs
# (dependency-free Node: security headers, immutable caching for
# hashed /assets/*, /api proxy to VITE_API_PROXY_TARGET).
FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production \
    HOST=0.0.0.0
# server.mjs defaults to 127.0.0.1; inside a container it must bind all
# interfaces or the published port cannot reach it. Publish loopback-only
# (-p 127.0.0.1:5173:5173) to keep it off the LAN.
COPY --chown=node:node --from=build /app/dist ./dist
COPY --chown=node:node package.json server.mjs ./
USER node
EXPOSE 5173
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=6 \
    CMD node -e "fetch('http://127.0.0.1:5173/').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"
CMD ["node", "server.mjs"]
