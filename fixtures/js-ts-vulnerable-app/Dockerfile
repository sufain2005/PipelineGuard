# Intentional misconfigurations for Trivy container/Dockerfile fixture testing
FROM node:latest
ENV FAKE_API_KEY="secret-fixture-value"
WORKDIR /app
COPY . .
CMD ["node", "src/server.ts"]
