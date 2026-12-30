"""Unit tests for scripts/audit_dockerfile.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SKILL_ROOT / "scripts"))

from audit_dockerfile import analyze_dockerfile, audit_repository  # noqa: E402


class AuditDockerfileTests(unittest.TestCase):
    def _make_repo(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def test_hardened_multistage_dockerfile_passes(self) -> None:
        root = self._make_repo()
        (root / ".dockerignore").write_text(".git\n.env\n.venv\n", encoding="utf-8")
        dockerfile = """
        # syntax=docker/dockerfile:1
        FROM python:3.12.8-slim AS builder
        WORKDIR /app
        COPY requirements.txt .
        RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

        FROM python:3.12.8-slim AS runtime
        ENV PYTHONUNBUFFERED=1
        RUN useradd --uid 10001 appuser
        WORKDIR /app
        COPY --from=builder /install /usr/local
        COPY --chown=10001:10001 . .
        USER 10001:10001
        CMD ["python", "app.py"]
        """
        (root / "Dockerfile").write_text(dockerfile, encoding="utf-8")

        scanned, findings = audit_repository(root)
        self.assertEqual(scanned, 1)
        self.assertEqual(findings, [])

    def test_detects_security_and_layer_hygiene_issues(self) -> None:
        root = self._make_repo()
        dockerfile = """
        FROM ubuntu:latest
        ARG API_SECRET=dev_secret_value
        ADD https://example.com/setup.sh /tmp/setup.sh
        RUN apt-get update && \\
            apt-get install -y curl
        RUN curl -fsSL https://example.com/install.sh | sh
        COPY . .
        """
        findings = analyze_dockerfile("Dockerfile", dockerfile, dockerfile_dir=root)
        rules = {f.rule for f in findings}
        self.assertEqual(
            rules,
            {
                "unpinned-base-tag",
                "secret-in-env-arg",
                "add-instead-of-copy",
                "apt-missing-no-install-recommends",
                "apt-cache-not-cleaned",
                "pipe-to-shell",
                "copy-dot-without-dockerignore",
                "root-final-user",
            },
        )

    def test_respects_inline_ignore_and_buildkit_cache_mount(self) -> None:
        dockerfile = """
        FROM node:22.13.0-alpine
        # container-hardening: ignore root-final-user
        RUN --mount=type=cache,target=/var/cache/apk apk add --no-cache git
        ADD app-bundle.tar.gz /opt/app/
        """
        findings = analyze_dockerfile("Dockerfile.dev", dockerfile)
        self.assertEqual(findings, [])

    def test_cli_json_and_strict_exit_code(self) -> None:
        root = self._make_repo()
        (root / "Dockerfile").write_text("FROM alpine:3.20\nRUN apk add curl\n", encoding="utf-8")

        script_path = SKILL_ROOT / "scripts" / "audit_dockerfile.py"
        proc = subprocess.run(
            [sys.executable, str(script_path), "--repo", str(root), "--format", "json", "--strict"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["scanned_files"], 1)
        self.assertEqual(payload["count"], 2)  # apk-missing-no-cache + root-final-user


if __name__ == "__main__":
    unittest.main()
