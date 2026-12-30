---
name: container-hardening-skill
description: Audit Dockerfiles and .dockerignore files for root execution, unpinned base images, secret leaks, pipe-to-shell installs, and bloated image layers using a zero-dependency Python parser and multi-stage hardening recipes. Use when reviewing Dockerfiles, fixing container security findings, or slimming image size.
compatibility: Requires Python 3.9+
metadata:
  author: veron-spec
  version: "1.0.0"
---

# Container Hardening Skill

Turn ad-hoc container reviews into a repeatable security and image-slimming workflow by pairing a deterministic, multi-stage-aware Dockerfile analyzer with hardened Python and Node.js recipes.

## Workflow

### 1. Run the Deterministic Dockerfile Analyzer
Run the bundled zero-dependency parser against the repository before making manual guesses:

```bash
python scripts/audit_dockerfile.py --repo . --format markdown
```

Useful flags:
- `--files path/to/Dockerfile`: Audit specific Dockerfile paths.
- `--format json`: Emit machine-readable findings for CI pipelines.
- `--severity high`: Focus on high-risk security findings first.
- `--strict`: Exit with code `1` when any finding is reported.

### 2. Triage Findings by Risk Category
Group `file:line` findings into three priorities:
1. **Execution & Supply-Chain Security (`high`)**:
   - `root-final-user`: Final runtime stage ends as `root` (or `USER 0`); switch to a dedicated non-root UID before `CMD`/`ENTRYPOINT`.
   - `secret-in-env-arg`: Sensitive key names (`*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*KEY*`) passed via `ARG` or `ENV` persist in image layer history.
   - `pipe-to-shell`: `curl ... | sh` / `wget ... | bash` executes unverified remote scripts.
   - `unpinned-base-tag`: Base `FROM` uses `:latest` or omits an explicit version/digest.
2. **Build Context & Layer Hygiene (`medium`)**:
   - `copy-dot-without-dockerignore`: `COPY . .` without a `.dockerignore` (or missing `.git`/`.env` exclusions) risks leaking secrets and bloating build context.
   - `apt-cache-not-cleaned` / `apk-missing-no-cache`: Package caches left inside `RUN` layers inflate final images.
   - `add-instead-of-copy`: Prefer `COPY` for local files unless extracting a local tarball.
3. **Slimming & Polish (`low`)**:
   - `apt-missing-no-install-recommends` / `pip-missing-no-cache`.

### 3. Harden Using Multi-Stage Recipes
Apply the matching template from `references/hardening-recipes.md`:
- Split build toolchains into a builder stage (`FROM ... AS builder`) and copy only runtime artifacts into a minimal final stage (`-slim` or `alpine` or `distroless`).
- Create a non-root user (`useradd` / `adduser`) and finish the final stage with `USER <uid>`.
- Replace build-time `ARG` secrets with BuildKit `--mount=type=secret`.
- Add or update `.dockerignore` to exclude `.git`, `.env*`, `node_modules`, `.venv`, and test fixtures.
- If an intentional exception is required (e.g., an init container that drops privileges in entrypoint), document it inline with `# container-hardening: ignore <rule>`.

### 4. Re-Verify Cleanliness
Re-run the analyzer after editing the Dockerfile and `.dockerignore`:

```bash
python scripts/audit_dockerfile.py --repo . --strict
```

## Guardrails
- Never hardcode credentials, tokens, or `.env` files into `COPY`, `ENV`, or `ARG`.
- Never suppress a finding with `# container-hardening: ignore ...` without stating the compensating runtime control.
- Only cite file paths, line numbers, and findings observed in tool output.
