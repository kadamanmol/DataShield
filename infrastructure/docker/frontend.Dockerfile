# Dashboard for local development: the Next.js dev server with hot reload (docker-compose.yml
# mounts ./frontend over /app and keeps this image's node_modules). Not a production image.
FROM node:22-slim

ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /app

# Dependencies first for layer caching, exactly as locked.
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./

# Run as the image's unprivileged "node" user. .next must exist and belong to it, because
# compose mounts an empty volume there.
RUN mkdir -p .next && chown -R node:node /app
USER node

EXPOSE 3000
CMD ["npm", "run", "dev", "--", "--hostname", "0.0.0.0", "--port", "3000"]
