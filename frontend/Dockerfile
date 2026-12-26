# Build the SPA, then serve the static bundle with `vite preview`.
# The preview server keeps the /api -> backend proxy from vite.config.js;
# point it at the backend service with VITE_API_PROXY_TARGET at runtime
# (vite reads the config when preview starts, so the env var is honoured).
FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install --no-audit --no-fund
COPY . .
RUN npm run build

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production
# vite itself is a devDependency but is the static server here, so carry
# the installed tree over from the build stage instead of reinstalling.
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json vite.config.js ./
EXPOSE 5173
CMD ["./node_modules/.bin/vite", "preview", "--host", "0.0.0.0", "--port", "5173"]
