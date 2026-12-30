# container-hardening-skill

An Agent Skill (`SKILL.md`) paired with a zero-dependency Python Dockerfile & `.dockerignore` analyzer (`scripts/audit_dockerfile.py`) that catches **root runtime stages, unpinned base images, `ENV`/`ARG` secret leaks, `curl | sh` installs, bloated package caches, and missing `.dockerignore` exclusions**.

## Why This Exists

External linters like `hadolint` and `trivy` require installing separate binaries, while pure-prose container skills leave coding agents to manually track multi-line `\` `RUN` chains, multi-stage `FROM ... AS ...` transitions, and `.dockerignore` hygiene. `container-hardening-skill` bundles a self-contained Python parser with production-ready multi-stage hardening templates.

## Features

- **Zero dependencies**: Runs purely on Python 3.9+ standard library.
- **Multi-stage & backslash-continuation aware**: Accurately tracks `FROM ... AS ...` stages so non-root `USER` enforcement targets the final runtime stage, and joins multi-line `\` instructions while preserving original line numbers.
- **Context-aware checks**: Recognizes BuildKit `--mount=type=cache`, skips `FROM scratch`, allows `ADD` for `.tar*` archive extraction, and inspects sibling `.dockerignore` files when `COPY . .` is used.
- **Inline opt-out**: Supports `# container-hardening: ignore <rule>` for documented exceptions.
- **CI-ready**: Supports `--format markdown|json`, `--files`, `--severity`, and `--strict`.

## Quick Start

Install into your agent's skills directory (for example `.agents/skills/container-hardening-skill/`), or run the analyzer directly:

```bash
python scripts/audit_dockerfile.py --repo . --format markdown
python scripts/audit_dockerfile.py --repo . --format json --strict
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Project Layout

```text
container-hardening-skill/
├── SKILL.md                              # Agent Skill definition and 4-step workflow
├── README.md                             # Overview, features, and usage
├── .gitignore
├── scripts/
│   └── audit_dockerfile.py               # Zero-dependency Dockerfile & .dockerignore analyzer
├── references/
│   └── hardening-recipes.md              # Multi-stage Python/Node.js templates & BuildKit secrets
├── examples/
│   └── sample-audit-report.md            # Sample audit output and remediation checklist
└── tests/
    └── test_audit_dockerfile.py          # Unit tests for multi-stage, cache, secret, and CLI rules
```

## License

MIT
