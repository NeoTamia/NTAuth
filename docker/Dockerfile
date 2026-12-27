# Production images. Build from the repository root: docker build -f docker/Dockerfile --target api .
# Targets: api, worker, web (Docker secrets files, the default), api-infisical, worker-infisical.
FROM oven/bun:1.5.0-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d AS workspace
WORKDIR /app
COPY package.json bun.lock bunfig.toml ./
COPY apps/api/package.json ./apps/api/
COPY apps/web/package.json ./apps/web/
COPY apps/worker/package.json ./apps/worker/
COPY packages/api-client/package.json ./packages/api-client/
COPY packages/config/package.json ./packages/config/
COPY packages/contracts/package.json ./packages/contracts/
COPY packages/database/package.json ./packages/database/
COPY packages/elysia-auth/package.json ./packages/elysia-auth/
COPY packages/observability/package.json ./packages/observability/
COPY packages/permissions/package.json ./packages/permissions/
COPY packages/test-utils/package.json ./packages/test-utils/
RUN bun install --frozen-lockfile --ignore-scripts
COPY . .
RUN bun --filter @neotamia/ntauth-contracts build

FROM oven/bun:1.5.0-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d AS runtime
WORKDIR /app
ENV NODE_ENV=production
RUN apt-get update \
    && apt-get upgrade --yes \
    && apt-get install --yes --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

FROM workspace AS api-build
RUN bun --filter @neotamia/ntauth-api build
# Operator commands (P1, SEC-03, SEC-15), run with `docker compose exec api bun cli/<name>.js`. Bundled next
# to dist/ so that `../migrations` resolves to the image's migrations like the API's.
RUN bun build apps/api/src/cli/bootstrap-admin.ts --outfile cli/bootstrap-admin.js --target bun \
    && bun build packages/database/src/seed-ntscout.ts --outfile cli/seed-ntscout.js --target bun \
    && bun build packages/database/src/reset-mfa-cli.ts --outfile cli/reset-mfa.js --target bun \
    && bun build apps/api/src/cli/secret-rotated.ts --outfile cli/secret-rotated.js --target bun

FROM runtime AS api
COPY --from=api-build --chown=bun:bun /app/apps/api/dist ./dist
COPY --from=api-build --chown=bun:bun /app/cli ./cli
COPY --from=api-build --chown=bun:bun /app/packages/database/migrations ./migrations
USER bun
EXPOSE 8080
CMD ["bun", "dist/index.js"]

FROM workspace AS worker-build
RUN bun --filter @neotamia/ntauth-worker build

FROM runtime AS worker
COPY --from=worker-build --chown=bun:bun /app/apps/worker/dist ./dist
USER bun
EXPOSE 8081
CMD ["bun", "dist/index.js"]

# Infisical variants for Coolify (NTAUTH-146, deploy/README.md#coolify): the same image plus the
# Infisical CLI and docker/infisical-entrypoint.sh, which loads the secrets at startup (Universal
# Auth) instead of the *_FILE Docker secrets. The CLI is the release archive, pinned by version and
# verified by the SHA-256 of the release's cli_<version>_checksums.txt; root-owned, run by `bun`.
# The web image has no secret: it has no variant.
FROM oven/bun:1.5.0-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d AS infisical-cli
ADD --checksum=sha256:552379d791af8b1ee1857caeaaddca2ec562ca0b1e20590608b7fdbbf9cca269 \
    https://github.com/Infisical/cli/releases/download/v0.46.4/cli_0.46.4_linux_amd64.tar.gz /tmp/infisical.tar.gz
RUN tar --no-same-owner -xzf /tmp/infisical.tar.gz -C /usr/local/bin infisical \
    && /usr/local/bin/infisical --version | grep -qx 'infisical version 0.46.4'

FROM api AS api-infisical
COPY --from=infisical-cli /usr/local/bin/infisical /usr/local/bin/infisical
COPY --chmod=0755 docker/infisical-entrypoint.sh /usr/local/bin/infisical-entrypoint
ENTRYPOINT ["infisical-entrypoint"]
CMD ["bun", "dist/index.js"]

FROM worker AS worker-infisical
COPY --from=infisical-cli /usr/local/bin/infisical /usr/local/bin/infisical
COPY --chmod=0755 docker/infisical-entrypoint.sh /usr/local/bin/infisical-entrypoint
ENTRYPOINT ["infisical-entrypoint"]
CMD ["bun", "dist/index.js"]

FROM workspace AS web-build
WORKDIR /app/apps/web
RUN bun --bun run build

FROM runtime AS web
COPY --from=web-build --chown=bun:bun /app/apps/web/.output ./.output
USER bun
EXPOSE 3000
CMD ["bun", ".output/server/index.mjs"]
