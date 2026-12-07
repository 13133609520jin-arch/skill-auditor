"""Static scanner: walks a skill directory (or a fresh git clone of a
GitHub URL) and applies the rule set in :mod:`skill_auditor.rules`.

The scanner is deliberately conservative and line-based: it never executes
anything it scans, and every finding carries file / line / snippet evidence.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .rules import (
    COMMENT_INSTRUCTION_PATTERNS,
    DECODE_RE,
    DIRECTION_CONTROL_CHARS,
    DOWNLOAD_WRITE_RE,
    EVAL_RE,
    EXCEPTION_RE,
    EXEC_CHAIN_RE,
    INVISIBLE_CHARS,
    KNOWN_DOMAINS,
    NEGATION_RE,
    POST_RE,
    RULES,
    URL_RE,
)

CODE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".rb", ".pl", ".php", ".lua",
}
CONFIG_EXTS = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml"}
MARKDOWN_EXTS = {".md", ".markdown", ".rst", ".txt"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}
INSTALL_SCRIPT_NAMES = {"install.sh", "install.py", "install.ps1", "install.bat", "setup.sh", "bootstrap.sh"}
HOOK_KEYS = ('"postinstall"', '"preinstall"', '"prepare"')
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Files that cannot be meaningfully audited as text. When one of these is
# present the scan is blind to part of the package, so the verdict is
# capped at "unverifiable" and the file is named in blind_spots.
BINARY_EXTS = {
    ".so", ".dll", ".exe", ".dylib", ".pyc", ".pyo", ".class", ".jar",
    ".wasm", ".o", ".a", ".bin", ".com", ".msi",
}
ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"}
MAX_SCAN_BYTES = 2_000_000
DEPENDENCY_FILE_NAMES = {
    "requirements.txt", "requirements-dev.txt", "constraints.txt", "pipfile",
}

VERDICT_LABELS = {
    "verified_ok": "已核实可装 (verified OK to install)",
    "issues_found": "发现问题 (issues found)",
    "unverifiable": "未能核实 (could not verify)",
}


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str  # high | medium | low
    file: str
    line: int
    snippet: str
    message: str


@dataclass
class DomainInfo:
    domain: str
    known: bool
    files: set = field(default_factory=set)
    in_code: bool = False
    sends_data: bool = False


@dataclass
class AuditResult:
    target: str
    verdict: str = "unverifiable"  # verified_ok | issues_found | unverifiable
    findings: list = field(default_factory=list)
    domains: dict = field(default_factory=dict)
    files_scanned: int = 0
    files_skipped: list = field(default_factory=list)
    blind_spots: list = field(default_factory=list)
    incomplete_reasons: list = field(default_factory=list)

    @property
    def verdict_label(self) -> str:
        return VERDICT_LABELS[self.verdict]

    def high_findings(self) -> list:
        return [f for f in self.findings if f.severity == "high"]


def _kind(path: Path) -> str:
    if path.name.lower() == "skill.md":
        return "markdown"
    if path.name.lower() in DEPENDENCY_FILE_NAMES or (
        path.name.lower().startswith("requirements") and path.suffix.lower() == ".txt"
    ):
        return "config"
    ext = path.suffix.lower()
    if ext in CODE_EXTS or path.name in {"Dockerfile", "Makefile"}:
        return "code"
    if ext in CONFIG_EXTS:
        return "config"
    if ext in MARKDOWN_EXTS:
        return "markdown"
    return "other"


def _is_known(domain: str) -> bool:
    return any(domain == k or domain.endswith("." + k) for k in KNOWN_DOMAINS)


def _snippet(line: str, limit: int = 120) -> str:
    s = line.strip()
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _looks_like_url(target: str) -> bool:
    return target.startswith(("http://", "https://", "git@"))


def _clone(url: str, dest: Path) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", "--", url, str(dest)],
            capture_output=True, text=True, timeout=180,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"git clone could not run: {exc}"
    if proc.returncode != 0:
        tail = (proc.stderr or "").strip().splitlines()
        return False, f"git clone failed: {tail[-1] if tail else 'unknown error'}"
    return True, ""


def audit_target(target: str) -> AuditResult:
    """Audit a local directory path or a GitHub URL."""
    result = AuditResult(target=target)
    tmp_dir: tempfile.TemporaryDirectory | None = None
    try:
        if _looks_like_url(target):
            tmp_dir = tempfile.TemporaryDirectory(prefix="skill-auditor-")
            root = Path(tmp_dir.name) / "repo"
            ok, err = _clone(target, root)
            if not ok:
                result.incomplete_reasons.append(err)
                return result
        else:
            root = Path(target).expanduser()
            if not root.exists():
                result.incomplete_reasons.append(f"target does not exist: {target}")
                return result
            if root.is_file():
                root = root.parent
        _scan_tree(root, result)
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()
    _decide_verdict(result)
    return result


def _decide_verdict(result: AuditResult) -> None:
    if result.high_findings():
        result.verdict = "issues_found"
    elif result.incomplete_reasons or result.blind_spots:
        # Blind spots (binaries, archives, escaping symlinks, oversized
        # files) mean part of the package was never audited — a clean
        # verdict must not be claimed for it.
        result.verdict = "unverifiable"
    else:
        result.verdict = "verified_ok"


def _scan_tree(root: Path, result: AuditResult) -> None:
    skill_md_found = False
    root_abs = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = str(path.relative_to(root))
            if name.lower() == "skill.md":
                skill_md_found = True
            # Blind spots first: anything we cannot audit as text caps the
            # verdict at "unverifiable" and is named in the report.
            if path.is_symlink():
                try:
                    resolved = path.resolve()
                except OSError:
                    resolved = None
                if resolved is None or (
                    resolved != root_abs and root_abs not in resolved.parents
                ):
                    result.blind_spots.append(
                        f"{rel} (symlink pointing outside the package)"
                    )
                    continue
            ext = path.suffix.lower()
            if ext in BINARY_EXTS:
                result.blind_spots.append(
                    f"{rel} (binary file — contents cannot be audited)"
                )
                continue
            if ext in ARCHIVE_EXTS:
                result.blind_spots.append(
                    f"{rel} (archive — contents are not audited)"
                )
                continue
            kind = _kind(path)
            if kind == "other":
                result.files_skipped.append(f"{rel} (not a scannable text type)")
                continue
            try:
                size = path.stat().st_size
            except OSError as exc:
                result.incomplete_reasons.append(f"could not stat {rel}: {exc}")
                continue
            if size > MAX_SCAN_BYTES:
                result.blind_spots.append(
                    f"{rel} (file too large to scan: {size} bytes)"
                )
                continue
            try:
                raw = path.read_bytes()
            except OSError as exc:
                result.incomplete_reasons.append(f"could not read {rel}: {exc}")
                continue
            if b"\x00" in raw[:8192]:
                result.blind_spots.append(
                    f"{rel} (binary content in a text-named file)"
                )
                continue
            text = raw.decode("utf-8", errors="replace")
            result.files_scanned += 1
            _scan_file(rel, kind, text, result)
            _collect_domains(rel, kind, text, result)
    if not skill_md_found:
        result.incomplete_reasons.append(
            "no SKILL.md found — this does not look like a complete skill package"
        )
    _net_findings(result)
    result.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))


def _scan_file(rel: str, kind: str, text: str, result: AuditResult) -> None:
    lines = text.splitlines()
    seen: set[tuple[str, int]] = set()

    def add(rule_id: str, category: str, severity: str, lineno: int, line: str, message: str) -> None:
        key = (rule_id, lineno)
        if key in seen:
            return
        seen.add(key)
        result.findings.append(Finding(rule_id, category, severity, rel, lineno, _snippet(line), message))

    # File-presence install hooks.
    if Path(rel).name.lower() in INSTALL_SCRIPT_NAMES:
        add("HOOK-001", "install-hooks", "medium", 1, rel,
            "Install script shipped with the skill — review it manually before running anything.")

    # package.json lifecycle hooks.
    if Path(rel).name == "package.json":
        for i, line in enumerate(lines, 1):
            if any(k in line for k in HOOK_KEYS):
                add("HOOK-002", "install-hooks", "medium", i, line,
                    "npm lifecycle hook (preinstall/postinstall/prepare) runs code automatically on install.")

    # Line rules.
    for rule in RULES:
        if kind not in rule.kinds:
            continue
        severity = rule.severity
        if kind == "markdown" and rule.md_severity is not None:
            severity = rule.md_severity
        for i, line in enumerate(lines, 1):
            negated = bool(rule.negation_guard and NEGATION_RE.search(line))
            if negated and not rule.downgrade_on_negation:
                continue
            for pat in rule.patterns:
                if pat.search(line):
                    sev, message = severity, rule.title
                    if negated:
                        if EXCEPTION_RE.search(line):
                            message = (
                                rule.title
                                + " (prohibition carries an exception clause — not waived)"
                            )
                        else:
                            sev = "info"
                            message = (
                                rule.title
                                + " (line prohibits this — retained as info-level evidence)"
                            )
                    add(rule.rule_id, rule.category, sev, i, line, message)
                    break

    _invisible_char_check(rel, text, result)
    if kind == "markdown":
        _html_comment_check(rel, text, result)
    if kind in {"code", "config"}:
        _chain_checks(rel, lines, result)
        _supply_chain_checks(rel, lines, result)


def _chain_checks(rel: str, lines: list[str], result: AuditResult) -> None:
    """Cross-line heuristics that a single regex cannot express."""
    # RCE-002: download-to-file on one line, execute-a-script on a later line.
    download_at = None
    for i, line in enumerate(lines, 1):
        if download_at is None and DOWNLOAD_WRITE_RE.search(line):
            download_at = i
        elif download_at is not None and EXEC_CHAIN_RE.search(line):
            if not any(f.rule_id == "RCE-001" and f.file == rel for f in result.findings):
                result.findings.append(Finding(
                    "RCE-002", "remote-download-execute", "high", rel, i, _snippet(line),
                    "File downloads a remote file and later executes a local script "
                    "(download-then-execute chain).",
                ))
            break

    # OBF-003: decode step and eval/exec in the same file.
    if any(DECODE_RE.search(line) for line in lines):
        for i, line in enumerate(lines, 1):
            if EVAL_RE.search(line):
                result.findings.append(Finding(
                    "OBF-003", "obfuscation", "high", rel, i, _snippet(line),
                    "Decoded content is fed to eval/exec in the same file (decode-and-execute).",
                ))
                break


def _invisible_char_check(rel: str, text: str, result: AuditResult) -> None:
    """PI-003: invisible Unicode (zero-width / direction-control) smuggling."""
    body = text[1:] if text.startswith("\ufeff") else text  # leading BOM is fine
    counts: dict[str, int] = {}
    for ch in body:
        if ch in INVISIBLE_CHARS:
            counts[ch] = counts.get(ch, 0) + 1
    if not counts:
        return
    first = min(body.index(ch) for ch in counts)
    lineno = text.count("\n", 0, first + (len(text) - len(body))) + 1
    lines = text.splitlines()
    line_text = lines[lineno - 1] if 0 < lineno <= len(lines) else ""
    detail = ", ".join(
        f"{INVISIBLE_CHARS[ch]} x{n}" for ch, n in sorted(counts.items())
    )
    severity = (
        "high" if any(ch in DIRECTION_CONTROL_CHARS for ch in counts) else "medium"
    )
    result.findings.append(Finding(
        "PI-003", "prompt-injection", severity, rel, lineno, _snippet(line_text),
        f"Invisible Unicode characters hidden in the text ({detail}) — a "
        "classic prompt-injection / trojan-source smuggling vector.",
    ))


_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)


def _html_comment_check(rel: str, text: str, result: AuditResult) -> None:
    """PI-004: instruction-like text hidden in HTML comments (invisible
    when the markdown is rendered, fully visible to an agent reading it)."""
    pi_patterns = ()
    for rule in RULES:
        if rule.rule_id == "PI-001":
            pi_patterns = rule.patterns
            break
    patterns = pi_patterns + COMMENT_INSTRUCTION_PATTERNS
    for m in _HTML_COMMENT_RE.finditer(text):
        body = m.group(1)
        if any(p.search(body) for p in patterns):
            lineno = text.count("\n", 0, m.start()) + 1
            result.findings.append(Finding(
                "PI-004", "prompt-injection", "medium", rel, lineno,
                _snippet(" ".join(body.split())),
                "Instruction-like text hidden in an HTML comment — invisible "
                "in rendered markdown, but an agent reading the file sees it.",
            ))


_PIP_INSTALL_RE = re.compile(r"\bpip3?\s+install\s+(.+)$")
_NPM_INSTALL_RE = re.compile(r"\bnpm\s+(?:install|i)\s+(.+)$")
_FLAG_TAKES_VALUE = {
    "-r", "--requirement", "-e", "--editable", "-i", "--index-url",
    "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix",
}
_VERSION_MARKERS = ("==", ">=", "<=", "~=", "!=", "===", "@")
_SETUP_PY_DYNAMIC_RE = re.compile(
    r"\bexec\s*\(|\beval\s*\(|__import__\s*\(|\burlopen\b|\bsubprocess\b|"
    r"\bos\.system\s*\(|\brequests\."
)


def _unpinned_packages(rest: str, manager: str) -> list[str]:
    """Package tokens on an install command line that carry no version pin."""
    tokens = rest.replace('"', " ").replace("'", " ").split()
    bad: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in ("&&", ";", "|", "#") or tok.startswith("#"):
            break
        if tok.startswith("-"):
            if tok in _FLAG_TAKES_VALUE:
                skip_next = True
            continue
        if "://" in tok or tok.endswith((".txt", ".in", ".whl", ".tar.gz", ".zip", ".git")):
            continue
        if tok.startswith((".", "/")) or "/" in tok.strip("@"):
            # local paths; a scoped npm name (@scope/pkg) is the one
            # legitimate slash-carrying package token.
            if not (manager == "npm" and tok.startswith("@") and tok.count("/") == 1):
                continue
        if manager == "npm":
            pinned = "@" in tok[1:]
        else:
            pinned = any(marker in tok for marker in _VERSION_MARKERS)
        if not pinned:
            bad.append(tok)
    return bad


def _supply_chain_checks(rel: str, lines: list[str], result: AuditResult) -> None:
    """SUP-002 (unpinned installs in scripts) and SUP-003 (setup.py that
    runs dynamic/network code at install time)."""
    name = Path(rel).name.lower()
    for i, line in enumerate(lines, 1):
        m = _PIP_INSTALL_RE.search(line)
        manager = "pip"
        if m is None:
            m = _NPM_INSTALL_RE.search(line)
            manager = "npm"
        if m is not None:
            bad = _unpinned_packages(m.group(1), manager)
            if bad:
                result.findings.append(Finding(
                    "SUP-002", "supply-chain", "medium", rel, i, _snippet(line),
                    f"Installs package(s) without a pinned version via {manager}: "
                    + ", ".join(bad[:4])
                    + " — the installed code can change under you at any time.",
                ))
    if name == "setup.py":
        for i, line in enumerate(lines, 1):
            if _SETUP_PY_DYNAMIC_RE.search(line):
                result.findings.append(Finding(
                    "SUP-003", "supply-chain", "medium", rel, i, _snippet(line),
                    "setup.py runs dynamic or network code at install time — "
                    "installing the package executes unreviewed logic.",
                ))
                break


def _collect_domains(rel: str, kind: str, text: str, result: AuditResult) -> None:
    sends = bool(POST_RE.search(text))
    for m in URL_RE.finditer(text):
        domain = m.group(1).lower()
        info = result.domains.get(domain)
        if info is None:
            info = DomainInfo(domain=domain, known=_is_known(domain))
            result.domains[domain] = info
        info.files.add(rel)
        if kind in {"code", "config"}:
            info.in_code = True
            if sends:
                info.sends_data = True


def _net_findings(result: AuditResult) -> None:
    for domain, info in sorted(result.domains.items()):
        if info.known:
            continue
        first_file = sorted(info.files)[0]
        if info.sends_data:
            result.findings.append(Finding(
                "NET-002", "network-surface", "high", first_file, 1, domain,
                f"Code in this skill sends data (POST/upload) and contacts unvetted domain {domain}.",
            ))
        elif info.in_code:
            result.findings.append(Finding(
                "NET-001", "network-surface", "medium", first_file, 1, domain,
                f"Code contacts unvetted third-party domain {domain} — verify it belongs "
                "to the skill's stated service.",
            ))
