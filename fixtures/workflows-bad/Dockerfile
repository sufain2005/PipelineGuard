# Intentionally insecure Dockerfile fixture for PipelineGuard Stage 3 testing
FROM node:latest
WORKDIR /app
ENV AWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE_INSECURE_ENV_SECRET
ENV API_TOKEN=pg_insecure_build_token_123456
COPY . .
CMD ["node", "index.js"]
