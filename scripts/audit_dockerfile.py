#!/usr/bin/env python3
"""Zero-dependency Dockerfile and .dockerignore security & hygiene analyzer."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

IGNORED_DIRS: Set[str] = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    "coverage",
}

SEVERITY_ORDER: Dict[str, int] = {"high": 0, "medium": 1, "low": 2}
IGNORE_TAG_RE = re.compile(r"#\s*container-hardening:\s*ignore\s+([A-Za-z0-9_,-]+)", re.IGNORECASE)

INSTRUCTION_RE = re.compile(r"^([A-Za-z]+)\s*(.*)$")
FROM_RE = re.compile(r"^(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([^\s]+))?", re.IGNORECASE)
SENSITIVE_KEY_RE = re.compile(
    r"(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?KEY|CREDENTIALS?)$",
    re.IGNORECASE,
)
PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:/usr/bin/env\s+)?(?:sh|bash|ash|dash|zsh)\b",
    re.IGNORECASE,
)
APT_INSTALL_RE = re.compile(r"\bapt-get\s+(?:[A-Za-z0-9_.-]+\s+)*install\b", re.IGNORECASE)
APT_CLEAN_RE = re.compile(r"/var/lib/apt/lists/\*", re.IGNORECASE)
APK_ADD_RE = re.compile(r"\bapk\s+add\b", re.IGNORECASE)
PIP_INSTALL_RE = re.compile(r"\bpip(?:3)?\s+install\b", re.IGNORECASE)
MOUNT_CACHE_RE = re.compile(r"--mount=type=cache\b", re.IGNORECASE)
ARCHIVE_EXT_RE = re.compile(r"\.(?:tar|tgz|tar\.gz|tar\.bz2|tar\.xz|txz)$", re.IGNORECASE)
COPY_DOT_RE = re.compile(r"^(?:--[A-Za-z0-9_-]+=\S+\s+)*(?:\./?|\.\s)", re.IGNORECASE)


@dataclass
class DockerInstruction:
    """Joined Dockerfile instruction preserving its starting 1-based line number."""

    keyword: str
    args: str
    start_line: int
    ignored_rules: Set[str]


@dataclass
class DockerFinding:
    """Single Dockerfile or .dockerignore security/hygiene finding."""

    severity: str  # "high" | "medium" | "low"
    rule: str
    file: str
    line: int
    message: str


def _is_dockerfile_name(name: str) -> bool:
    lower = name.lower()
    return (
        lower == "dockerfile"
        or lower.startswith("dockerfile.")
        or lower.endswith(".dockerfile")
    )


def discover_dockerfiles(
    repo_root: Path,
    explicit_files: Sequence[str] = (),
    ignore_patterns: Sequence[str] = (),
) -> List[str]:
    """Discover Dockerfiles in repo_root or validate explicit file paths."""
    if explicit_files:
        found: List[str] = []
        for raw in explicit_files:
            p = (repo_root / raw).resolve()
            if p.is_file():
                found.append(p.relative_to(repo_root).as_posix())
        return sorted(found)

    results: List[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = Path(dirpath).relative_to(repo_root)
        rel_dir_posix = "" if rel_dir == Path(".") else rel_dir.as_posix()

        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            if d in IGNORED_DIRS:
                continue
            cand = f"{rel_dir_posix}/{d}" if rel_dir_posix else d
            if any(fnmatch.fnmatch(cand, pat) for pat in ignore_patterns):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if not _is_dockerfile_name(fname):
                continue
            rel_posix = f"{rel_dir_posix}/{fname}" if rel_dir_posix else fname
            if any(fnmatch.fnmatch(rel_posix, pat) for pat in ignore_patterns):
                continue
            results.append(rel_posix)

    return sorted(results)


def parse_dockerfile(text: str) -> List[DockerInstruction]:
    """Parse Dockerfile text into instructions while joining backslash continuations."""
    instructions: List[DockerInstruction] = []
    lines = text.splitlines()
    pending_ignores: Set[str] = set()

    i = 0
    n = len(lines)
    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("#"):
            for m in IGNORE_TAG_RE.finditer(stripped):
                for rule in m.group(1).split(","):
                    cleaned = rule.strip().lower()
                    if cleaned:
                        pending_ignores.add(cleaned)
            i += 1
            continue

        start_line = i + 1
        chunks: List[str] = []
        while i < n:
            part = lines[i].rstrip()
            if part.strip().startswith("#"):
                for m in IGNORE_TAG_RE.finditer(part):
                    for rule in m.group(1).split(","):
                        cleaned = rule.strip().lower()
                        if cleaned:
                            pending_ignores.add(cleaned)
                i += 1
                continue
            has_cont = part.endswith("\\")
            if has_cont:
                chunks.append(part[:-1].strip())
                i += 1
                continue
            chunks.append(part.strip())
            i += 1
            break

        joined = " ".join(c for c in chunks if c).strip()
        if not joined:
            pending_ignores = set()
            continue

        m = INSTRUCTION_RE.match(joined)
        if m:
            instructions.append(
                DockerInstruction(
                    keyword=m.group(1).upper(),
                    args=m.group(2).strip(),
                    start_line=start_line,
                    ignored_rules=set(pending_ignores),
                )
            )
        pending_ignores = set()

    return instructions


def _check_dockerignore(dockerfile_dir: Path) -> Tuple[bool, List[str]]:
    ignore_path = dockerfile_dir / ".dockerignore"
    if not ignore_path.is_file():
        return False, []
    try:
        entries = [
            line.strip()
            for line in ignore_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    except OSError:
        return True, []
    return True, entries


def _is_sensitive_assignment(args: str) -> List[str]:
    """Return sensitive variable names assigned or declared in ENV/ARG."""
    flagged: List[str] = []
    # Handle `ENV K=V K2=V2` or `ENV K V` or `ARG K=V` or `ARG K`
    tokens = args.split()
    for tok in tokens:
        if "=" in tok:
            key = tok.split("=", 1)[0].strip()
            val = tok.split("=", 1)[1].strip()
            if SENSITIVE_KEY_RE.search(key) and val and not val.startswith("$"):
                flagged.append(key)
        else:
            key = tok.strip()
            if SENSITIVE_KEY_RE.search(key):
                flagged.append(key)
            break
    return flagged


def analyze_dockerfile(
    rel_posix: str,
    text: str,
    dockerfile_dir: Optional[Path] = None,
) -> List[DockerFinding]:
    """Audit a parsed Dockerfile and its sibling .dockerignore."""
    instructions = parse_dockerfile(text)
    findings: List[DockerFinding] = []
    global_ignores: Set[str] = set()

    def add(inst: DockerInstruction, severity: str, rule: str, message: str) -> None:
        if rule in inst.ignored_rules or "all" in inst.ignored_rules:
            return
        findings.append(
            DockerFinding(
                severity=severity,
                rule=rule,
                file=rel_posix,
                line=inst.start_line,
                message=message,
            )
        )

    stages: List[Dict[str, object]] = []
    current_stage: Optional[Dict[str, object]] = None
    checked_dockerignore = False

    for inst in instructions:
        global_ignores.update(inst.ignored_rules)
        kw = inst.keyword
        args = inst.args

        if kw == "FROM":
            m = FROM_RE.match(args)
            image = m.group(1) if m else args
            current_stage = {
                "from_inst": inst,
                "image": image,
                "last_user": "root",
            }
            stages.append(current_stage)

            lower_img = image.lower()
            if lower_img != "scratch" and not lower_img.startswith("$"):
                if "@sha256:" not in lower_img:
                    # Split registry/port before checking tag colon.
                    last_segment = lower_img.rsplit("/", 1)[-1]
                    if ":" not in last_segment:
                        add(
                            inst,
                            "high",
                            "unpinned-base-tag",
                            f"Base image `{image}` omits an explicit version tag or `@sha256:` digest.",
                        )
                    elif last_segment.endswith(":latest"):
                        add(
                            inst,
                            "high",
                            "unpinned-base-tag",
                            f"Base image `{image}` uses mutable `:latest` tag; pin a specific version or digest.",
                        )
            continue

        if kw == "USER" and current_stage is not None:
            user_val = args.split(":", 1)[0].strip().lower()
            current_stage["last_user"] = user_val
            continue

        if kw in {"ENV", "ARG"}:
            for key in _is_sensitive_assignment(args):
                add(
                    inst,
                    "high",
                    "secret-in-env-arg",
                    f"`{kw}` references sensitive key `{key}`; image layers are inspectable—use BuildKit `--mount=type=secret` or runtime injection.",
                )
            continue

        if kw == "ADD":
            sources = args.split()[:-1] if len(args.split()) >= 2 else args.split()
            is_local_tar = any(ARCHIVE_EXT_RE.search(s) for s in sources) and not any(
                s.lower().startswith(("http://", "https://")) for s in sources
            )
            if not is_local_tar:
                add(
                    inst,
                    "medium",
                    "add-instead-of-copy",
                    "Prefer `COPY` over `ADD` unless explicitly extracting a local archive.",
                )
            continue

        if kw == "COPY":
            if (
                dockerfile_dir is not None
                and not checked_dockerignore
                and "--from=" not in args.lower()
                and COPY_DOT_RE.match(args)
            ):
                checked_dockerignore = True
                exists, entries = _check_dockerignore(dockerfile_dir)
                if not exists:
                    add(
                        inst,
                        "medium",
                        "copy-dot-without-dockerignore",
                        "`COPY .` without a `.dockerignore` can leak `.git`, `.env`, or caches into the build context.",
                    )
                else:
                    has_git = any(".git" in e for e in entries)
                    has_env = any(".env" in e for e in entries)
                    if not (has_git and has_env):
                        add(
                            inst,
                            "low",
                            "weak-dockerignore",
                            "`.dockerignore` exists but does not explicitly exclude both `.git` and `.env`.",
                        )
            continue

        if kw == "RUN":
            if PIPE_TO_SHELL_RE.search(args):
                add(
                    inst,
                    "high",
                    "pipe-to-shell",
                    "`RUN` pipes remote content directly to a shell (`curl|wget ... | sh`); verify checksums or install pinned packages.",
                )

            has_cache_mount = bool(MOUNT_CACHE_RE.search(args))
            if APT_INSTALL_RE.search(args):
                if "--no-install-recommends" not in args:
                    add(
                        inst,
                        "low",
                        "apt-missing-no-install-recommends",
                        "`apt-get install` without `--no-install-recommends` pulls unnecessary packages.",
                    )
                if not has_cache_mount and not APT_CLEAN_RE.search(args):
                    add(
                        inst,
                        "medium",
                        "apt-cache-not-cleaned",
                        "`apt-get install` without `rm -rf /var/lib/apt/lists/*` in the same `RUN` bloats image size.",
                    )

            if APK_ADD_RE.search(args) and "--no-cache" not in args and "/var/cache/apk" not in args:
                add(
                    inst,
                    "medium",
                    "apk-missing-no-cache",
                    "`apk add` without `--no-cache` leaves APK index files inside the image layer.",
                )

            if PIP_INSTALL_RE.search(args) and not has_cache_mount and "--no-cache-dir" not in args:
                add(
                    inst,
                    "low",
                    "pip-missing-no-cache",
                    "`pip install` without `--no-cache-dir` stores wheel caches in the image layer.",
                )

    # Check non-root USER on the final runtime stage.
    if stages:
        final = stages[-1]
        from_inst = final["from_inst"]
        assert isinstance(from_inst, DockerInstruction)
        final_img = str(final["image"]).lower()
        last_user = str(final["last_user"])
        if final_img != "scratch" and last_user in {"root", "0"}:
            if "root-final-user" not in global_ignores and "all" not in global_ignores:
                add(
                    from_inst,
                    "high",
                    "root-final-user",
                    "Final runtime stage ends as `root`; add a dedicated non-root `USER` before `CMD`/`ENTRYPOINT`.",
                )

    return findings


def audit_repository(
    repo_root: Path,
    explicit_files: Sequence[str] = (),
    ignore_patterns: Sequence[str] = (),
    min_severity: str = "low",
) -> Tuple[int, List[DockerFinding]]:
    """Audit discovered Dockerfiles in repo_root."""
    resolved = repo_root.resolve()
    dockerfiles = discover_dockerfiles(
        resolved,
        explicit_files=explicit_files,
        ignore_patterns=ignore_patterns,
    )

    threshold = SEVERITY_ORDER[min_severity]
    all_findings: List[DockerFinding] = []

    for rel_posix in dockerfiles:
        full = resolved / rel_posix
        try:
            text = full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for item in analyze_dockerfile(rel_posix, text, dockerfile_dir=full.parent):
            if SEVERITY_ORDER[item.severity] <= threshold:
                all_findings.append(item)

    all_findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line, f.rule))
    return len(dockerfiles), all_findings


def format_markdown(repo_root: Path, scanned: int, findings: List[DockerFinding]) -> str:
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity] += 1

    lines: List[str] = [
        "# Container Hardening Audit",
        "",
        f"- **Repository**: `{repo_root.resolve()}`",
        f"- **Scanned Dockerfiles**: `{scanned}`",
        f"- **Findings**: `{len(findings)}` (`high`: {counts['high']}, `medium`: {counts['medium']}, `low`: {counts['low']})",
    ]
    if not findings:
        lines.extend(["", "No container hardening hazards detected."])
        return "\n".join(lines)

    lines.extend(
        [
            "",
            "## Findings",
            "",
            "| Severity | File | Line | Rule | Summary |",
            "| :--- | :--- | ---: | :--- | :--- |",
        ]
    )
    for f in findings:
        msg = f.message.replace("|", "\\|")
        lines.append(f"| {f.severity.upper()} | `{f.file}` | {f.line} | `{f.rule}` | {msg} |")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit_dockerfile",
        description="Audit Dockerfiles and .dockerignore files for security and layer-hygiene hazards.",
    )
    parser.add_argument("--repo", default=".", help="Repository root path (default: .).")
    parser.add_argument(
        "--files",
        nargs="*",
        default=[],
        help="Optional explicit Dockerfile paths relative to --repo.",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Glob pattern of paths to skip (repeatable).",
    )
    parser.add_argument(
        "--severity",
        choices=("high", "medium", "low"),
        default="low",
        help="Minimum severity level to report (default: low).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any finding is detected.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    repo_root = Path(args.repo)
    if not repo_root.is_dir():
        print(f"Error: '{repo_root}' is not an existing directory.", file=sys.stderr)
        return 2

    scanned, findings = audit_repository(
        repo_root=repo_root,
        explicit_files=args.files,
        ignore_patterns=args.ignore,
        min_severity=args.severity,
    )

    if args.format == "json":
        payload = {
            "repo": str(repo_root.resolve()),
            "scanned_files": scanned,
            "count": len(findings),
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_markdown(repo_root, scanned, findings))

    if args.strict and findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
