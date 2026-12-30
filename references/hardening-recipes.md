# Container Hardening Recipes

Use these patterns when fixing findings reported by `scripts/audit_dockerfile.py`.

---

## 1. Hardened Multi-Stage Python Service

```dockerfile
# syntax=docker/dockerfile:1
FROM python:3.12.8-slim AS builder

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.12.8-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid 10001 --create-home --shell /sbin/nologin appuser

WORKDIR /app
COPY --from=builder /install /usr/local
COPY --chown=10001:10001 . .

USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

---

## 2. Hardened Multi-Stage Node.js Service

```dockerfile
# syntax=docker/dockerfile:1
FROM node:22.13.0-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

FROM node:22.13.0-alpine AS runtime
ENV NODE_ENV=production
WORKDIR /app

RUN addgroup -g 10001 -S appgroup \
    && adduser -u 10001 -S appuser -G appgroup

COPY --from=deps --chown=10001:10001 /app/node_modules ./node_modules
COPY --chown=10001:10001 . .

USER 10001:10001
EXPOSE 3000
CMD ["node", "server.js"]
```

---

## 3. BuildKit Secret Mounts (Replacing `ARG` / `ENV` Secrets)

Before (secret persists in `docker history` and image layers):
```dockerfile
ARG NPM_TOKEN
RUN npm config set //registry.npmjs.org/:_authToken=${NPM_TOKEN} && npm ci
```

After (secret is never written to any image layer):
```dockerfile
# syntax=docker/dockerfile:1
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \
    npm ci --omit=dev
```

---

## 4. Recommended `.dockerignore` Starter

```gitignore
.git
.gitignore
.env
.env.*
!.env.example
node_modules
.venv
venv
__pycache__
*.pyc
coverage
dist
tests
```
