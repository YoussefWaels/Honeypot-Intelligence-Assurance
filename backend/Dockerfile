FROM node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev --no-audit --no-fund

# The frontend comes from a second build context, given only for the `web` target.
FROM node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS pages
WORKDIR /app
COPY --from=frontend package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY --from=frontend tsconfig.json vite.config.ts index.html ./
COPY --from=frontend public ./public
COPY --from=frontend src ./src
RUN npm run build

FROM node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS runtime
WORKDIR /app
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
USER 1000:1000
ENV NODE_ENV=production
CMD ["node", "dist/server.js"]

FROM runtime AS web
COPY --from=pages /app/dist ./pages
ENV WEB_PAGES_DIRECTORY=/app/pages
# Large blocks go back to the system when freed. Otherwise each worker thread keeps the 19 MiB of its last password hash.
ENV MALLOC_MMAP_THRESHOLD_=1048576
CMD ["node", "dist/web.js"]

# The default image, shared by the other backend services, has no frontend.
FROM runtime
