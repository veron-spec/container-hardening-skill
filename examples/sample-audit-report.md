# Sample Container Hardening Report

Example output from `python scripts/audit_dockerfile.py --repo . --format markdown`:

```markdown
# Container Hardening Audit

- **Repository**: `/path/to/web-api`
- **Scanned Dockerfiles**: `1`
- **Findings**: `4` (`high`: 2, `medium`: 2, `low`: 0)

## Findings

| Severity | File | Line | Rule | Summary |
| :--- | :--- | ---: | :--- | :--- |
| HIGH | `Dockerfile` | 1 | `unpinned-base-tag` | Base image `python:latest` uses a mutable tag; pin an explicit version or `@sha256:` digest. |
| HIGH | `Dockerfile` | 1 | `root-final-user` | Final runtime stage has no non-root `USER`; container processes will run as `root`. |
| MEDIUM | `Dockerfile` | 4 | `apt-cache-not-cleaned` | `apt-get install` without cleaning `/var/lib/apt/lists/*` bloats the image layer. |
| MEDIUM | `Dockerfile` | 6 | `copy-dot-without-dockerignore` | `COPY . .` has no sibling `.dockerignore`; `.git` or `.env` files may enter the build context. |
```

## Example Remediation Checklist

1. Pin `FROM python:3.12.8-slim` and split build dependencies into a builder stage.
2. Add `rm -rf /var/lib/apt/lists/*` and `--no-install-recommends` to the `apt-get` `RUN` layer.
3. Add a `.dockerignore` excluding `.git`, `.env*`, `.venv`, and `__pycache__`.
4. Create a dedicated `appuser` (`10001`) and finish the final stage with `USER 10001:10001`.
