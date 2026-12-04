# Intentionally hardened Dockerfile fixture for PipelineGuard Stage 3 testing
FROM node:22.14.0-alpine3.21
WORKDIR /app
COPY --chown=node:node package.json ./
USER node
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["node", "-e", "process.exit(0)"]
CMD ["node", "index.js"]
