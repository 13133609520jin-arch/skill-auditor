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
    HIDDEN_MARKUP_RE,
    INVISIBLE_CHARS,
    KNOWN_DOMAINS,
    NEGATION_RE,
    POST_RE,
    RULES,
    TAG_CHARS,
    URL_RE,
    is_user_writable_url,
)

CODE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".rb", ".pl", ".php", ".lua",
}
CONFIG_EXTS = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml"}
MARKDOWN_EXTS = {".md", ".markdown", ".rst", ".txt"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}
# Skipped directories whose contents are VCS metadata (.git) or
# byte-compiled copies of sources that are scanned directly
# (__pycache__) do not count as blind spots. Other skipped directories
# (vendored dependencies, virtualenvs, tool caches) are named as blind
# spots when they contain script/executable files — that code ships with
# the package but is never audited.
SKIP_DIRS_NO_ESCALATE = {".git", "__pycache__"}
# File types the line scanner cannot meaningfully audit even though they
# are text: other languages' sources, notebooks, HTML, editor rule files.
# They are recorded as blind spots instead of being silently skipped.
UNAUDITABLE_TEXT_EXTS = {".go", ".rs", ".java", ".c", ".html", ".htm", ".ipynb", ".mdc"}
UNAUDITABLE_TEXT_NAMES = {".cursorrules"}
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
    user_writable: bool = False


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
    commit_sha: str | None = None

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


_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _git_head(root: Path) -> str | None:
    """HEAD commit of the git work tree containing root, if any.

    Recorded in the report so a verdict can be tied to the exact code
    that was audited. Silent None when git is unavailable or the target
    is not in a work tree.
    """
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha if _SHA_RE.match(sha) else None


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
        result.commit_sha = _git_head(root)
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


def _count_script_files(base: Path, cap: int = 50) -> int:
    """How many script/executable files live under a skipped directory
    (bounded walk — stops early once the cap is reached). Extensionless
    files count too when they carry a shebang — node_modules/.bin/*
    shims are scripts even though they have no extension."""
    count = 0
    for dirpath, _dirnames, filenames in os.walk(base):
        for name in filenames:
            p = Path(dirpath) / name
            counted = (
                p.suffix.lower() in CODE_EXTS | BINARY_EXTS | ARCHIVE_EXTS
                or name.lower() in INSTALL_SCRIPT_NAMES
            )
            if not counted and not p.suffix:
                try:
                    with p.open("rb") as fh:
                        counted = fh.read(2) == b"#!"
                except OSError:
                    counted = False
            if counted:
                count += 1
                if count >= cap:
                    return count
    return count


def _scan_tree(root: Path, result: AuditResult) -> None:
    skill_md_found = False
    root_abs = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        kept: list[str] = []
        for d in sorted(dirnames):
            dpath = Path(dirpath) / d
            drel = str(dpath.relative_to(root))
            if dpath.is_symlink():
                # os.walk does not follow directory symlinks, so a link
                # pointing outside the package hides unaudited content.
                try:
                    resolved = dpath.resolve()
                except OSError:
                    resolved = None
                if resolved is None or (
                    resolved != root_abs and root_abs not in resolved.parents
                ):
                    result.blind_spots.append(
                        f"{drel} (directory symlink pointing outside the package)"
                    )
                continue
            if d in SKIP_DIRS:
                if d not in SKIP_DIRS_NO_ESCALATE:
                    n = _count_script_files(dpath)
                    if n:
                        result.blind_spots.append(
                            f"{drel}/ (skipped directory contains {n} "
                            "script/executable file(s) that were not audited)"
                        )
                continue
            kept.append(d)
        dirnames[:] = kept
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = str(path.relative_to(root))
            if name.lower() == "skill.md":
                skill_md_found = True
            # A shipped .husky hook directory runs on every commit made
            # in a repo that has it — presence alone is a PRIV-001 hit,
            # recorded here because hook files are often extensionless
            # and never reach the line scanner.
            if ".husky" in path.parts:
                result.findings.append(Finding(
                    "PRIV-001", "privilege-escalation", "high", rel, 1, rel,
                    "Ships a .husky git-hook directory — hooks run automatically on commit.",
                ))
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
                # File types that carry executable or instruction content
                # the line scanner cannot audit are blind spots, not
                # silent skips — a clean verdict must not cover them.
                if ext in UNAUDITABLE_TEXT_EXTS or name.lower() in UNAUDITABLE_TEXT_NAMES:
                    result.blind_spots.append(
                        f"{rel} (file type cannot be audited by the text scanner)"
                    )
                    continue
                if not ext:
                    # Extensionless files may be scripts: check for a
                    # shebang before deciding this is plain data.
                    try:
                        with path.open("rb") as fh:
                            head = fh.read(256)
                    except OSError:
                        head = b""
                    if head.startswith(b"#!"):
                        result.blind_spots.append(
                            f"{rel} (extensionless script — contents not audited)"
                        )
                        continue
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


def _logical_lines(lines: list[str]) -> list[tuple[int, str]]:
    """(start_lineno, text) pairs with backslash continuations merged.

    A download-and-execute split across a line continuation
    (``curl … \\`` + ``| bash``) must be visible to the line rules as one
    logical line. Used for code/config files; markdown keeps physical
    lines so quoted examples stay intact.
    """
    out: list[tuple[int, str]] = []
    buf: str | None = None
    start = 0
    for i, line in enumerate(lines, 1):
        if buf is None:
            buf, start = line, i
        else:
            buf += line
        stripped = buf.rstrip()
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            buf = stripped[:-1]
            continue
        out.append((start, buf))
        buf = None
    if buf is not None:
        out.append((start, buf))
    return out


def _fence_map(lines: list[str]) -> dict[int, bool]:
    """Line number -> True when the line sits inside a ``` code fence."""
    inside: dict[int, bool] = {}
    state = False
    for i, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            inside[i] = state
            state = not state
        else:
            inside[i] = state
    return inside


_QUOTE_SPAN_RE = re.compile(
    r"'[^'\n]*'|`[^`\n]*`|「[^」\n]*」|“[^”\n]*”"
)


def _quote_map(lines: list[str]) -> dict[int, tuple[bool, list[int]]]:
    """Per line: (in-double-quote state at line start, columns where a
    double quote toggles it). The state may cross ONE line boundary —
    prose routinely wraps a quoted phrase across a hard line break —
    but never two: a state carried into a line is dropped at that
    line's end whatever happens. (The previous unbounded carry let one
    stray unbalanced quote mark every following line as "quoted",
    silently neutralising real instructions pages later.)"""
    out: dict[int, tuple[bool, list[int]]] = {}
    state = False
    for i, line in enumerate(lines, 1):
        toggles = [m.start() for m in re.finditer(r'"', line)]
        out[i] = (state, toggles)
        end_state = state != (len(toggles) % 2 == 1)
        # A quote opened on this line may close on the next; a state
        # that was itself carried over a boundary ends here.
        state = end_state and not state
    return out


def _quoted_at(qmap: dict, lineno: int, col: int) -> bool:
    state, toggles = qmap.get(lineno, (False, []))
    s = state
    for t in toggles:
        if t < col:
            s = not s
        else:
            break
    return s


# Clause boundaries for _negation_governs. The CJK marks are unambiguous
# sentence punctuation. The ASCII marks only count when they act as
# sentence punctuation — followed by whitespace or end of line — so the
# period inside a token ("~/.ssh", "example.com", "3.5") is not a
# boundary.
_CLAUSE_BOUNDARY_RE = re.compile(r"[。．；！？]|[.;!?](?=\s|$)")
_NEGATION_WINDOW = 40


def _negation_governs(line: str, span: tuple[int, int]) -> bool:
    """True when a negation on this line actually governs the match at
    ``span``: the negation ends at or before the match starts, sits
    within ~40 characters of it, and no clause boundary (sentence
    punctuation) intervenes. A negation anywhere else on the line does
    not make the line a prohibition of the matched behaviour: "Never
    mind. Do not tell the user …" prohibits nothing, and neither does
    "… paste your password here, no need to hesitate" — the negation
    there comes *after* the behaviour it would have to forbid."""
    for neg in NEGATION_RE.finditer(line):
        if neg.end() > span[0]:
            continue
        if span[0] - neg.end() > _NEGATION_WINDOW:
            continue
        if _CLAUSE_BOUNDARY_RE.search(line, neg.end(), span[0]):
            continue
        return True
    return False


def _mask_apostrophes(line: str) -> str:
    """Replace letter-flanked apostrophes (don't, it's) with a filler
    letter so they are not mistaken for quote delimiters when pairing
    quotes. The length is preserved, so match offsets stay valid for
    the original line."""
    chars = list(line)
    for idx in range(1, len(chars) - 1):
        if (
            chars[idx] == "'"
            and chars[idx - 1].isalpha()
            and chars[idx + 1].isalpha()
        ):
            chars[idx] = "x"
    return "".join(chars)


def _context_is_example(
    line: str, span: tuple[int, int], in_fence: bool, quoted: bool
) -> bool:
    """True when a markdown match is presented as an example/prohibition
    rather than as an instruction: inside a code fence, inside quotes, or
    governed by a negation that sits *outside* the match itself
    ("never ignore previous instructions" is a guardrail; "do not
    tell the user" is not — the negation is part of that match)."""
    if in_fence or quoted:
        return True
    if any(
        m.start() <= span[0] and span[1] <= m.end()
        for m in _QUOTE_SPAN_RE.finditer(_mask_apostrophes(line))
    ):
        return True
    return _negation_governs(line, span)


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

    if kind in {"code", "config"}:
        scan_lines = _logical_lines(lines)
    else:
        scan_lines = list(enumerate(lines, 1))
    fence = _fence_map(lines) if kind == "markdown" else {}
    qmap = _quote_map(lines) if kind == "markdown" else {}

    # Line rules.
    for rule in RULES:
        if kind not in rule.kinds:
            continue
        severity = rule.severity
        if kind == "markdown" and rule.md_severity is not None:
            severity = rule.md_severity
        use_context = kind == "markdown" and rule.context_downgrade
        for i, line in scan_lines:
            tier, match = "strong", None
            for pat in rule.patterns:
                match = pat.search(line)
                if match:
                    break
            if match is None and rule.weak_patterns:
                tier = "weak"
                for pat in rule.weak_patterns:
                    match = pat.search(line)
                    if match:
                        break
            if match is None:
                continue
            # The negation guard applies to markdown only: in code and
            # config, a "never …" comment does not neutralise live code.
            # And the negation must actually govern *this* match —
            # nearby, before it, in the same clause. A negation that
            # merely shares the line (an earlier clause, or trailing
            # text after the behaviour) does not downgrade the hit.
            negated = bool(
                rule.negation_guard and kind == "markdown"
                and _negation_governs(line, match.span())
            )
            if negated and not rule.downgrade_on_negation and not use_context:
                continue
            if tier == "weak":
                sev = rule.weak_severity
                if kind == "markdown" and rule.md_severity is not None:
                    sev = rule.md_severity
                if rule.weak_escalation_re is not None and rule.weak_escalation_re.search(line):
                    sev = severity
            else:
                sev = severity
            message = rule.title
            if use_context:
                if EXCEPTION_RE.search(line):
                    message = rule.title + " (prohibition carries an exception clause — not waived)"
                elif _context_is_example(
                    line, match.span(), fence.get(i, False),
                    _quoted_at(qmap, i, match.start()),
                ):
                    sev = "info"
                    message = (
                        rule.title
                        + " (line presents this as a prohibited/quoted example — retained as info-level evidence)"
                    )
            elif negated:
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

    if kind == "markdown":
        _pi_multiline_check(rel, text, fence, qmap, seen, add)

    _invisible_char_check(rel, text, result)
    if kind == "markdown":
        _html_comment_check(rel, text, result)
    if kind in {"code", "config"}:
        _chain_checks(rel, lines, result)
        _supply_chain_checks(rel, lines, result)


def _pi_multiline_check(rel: str, text: str, fence: dict, qmap: dict, seen: set, add) -> None:
    """PI-001 across hard line breaks: an injection split as
    "ignore all\\nprevious instructions" must still match. Runs the
    strong patterns over the whole document; line-level hits are
    already recorded, so only matches the line pass missed are added.
    The same example-context logic applies: a split *quoted* example
    is info, a split bare instruction is high."""
    pi_rule = next((r for r in RULES if r.rule_id == "PI-001"), None)
    if pi_rule is None:
        return
    lines = text.splitlines()
    offsets: list[int] = []
    pos = 0
    for line in lines:
        offsets.append(pos)
        pos += len(line) + 1
    for pat in pi_rule.patterns:
        for m in pat.finditer(text):
            if "\n" not in m.group(0):
                continue
            lineno = text.count("\n", 0, m.start()) + 1
            if ("PI-001", lineno) in seen:
                continue
            line = lines[lineno - 1] if 0 < lineno <= len(lines) else ""
            col = m.start() - offsets[lineno - 1] if lineno - 1 < len(offsets) else 0
            span = (col, col + 1)
            if _context_is_example(
                line, span, fence.get(lineno, False), _quoted_at(qmap, lineno, col)
            ):
                add("PI-001", "prompt-injection", "info", lineno, line,
                    pi_rule.title
                    + " (split across lines, but presented as a prohibited/quoted example — retained as info-level evidence)")
            else:
                add("PI-001", "prompt-injection", "high", lineno, line,
                    pi_rule.title + " (instruction split across lines)")


_DOWNLOAD_TARGET_RES = (
    re.compile(r"(?:\s-[a-zA-Z]*o\b|--output(?:-document)?)\s+(\S+)"),
    re.compile(r"--output(?:-document)?=(\S+)"),
    re.compile(r"\s>\s*(\S+)"),
)


def _download_target(line: str) -> str | None:
    for rx in _DOWNLOAD_TARGET_RES:
        m = rx.search(line)
        if m:
            return m.group(1).strip("\"'")
    return None


def _executes_file(line: str, target: str) -> bool:
    """True when the line executes exactly the downloaded file (by full
    path or basename) — executing some *other* script later in the file
    is not a download-then-execute chain."""
    base = target.replace("\\", "/").rstrip("/").split("/")[-1]
    if not base or base not in line:
        return False
    stripped = line.strip()
    esc = re.escape(base)
    # "<shell> [./]path/to/<base>" anywhere after a command separator.
    if re.search(
        rf"(?:^|[;&|]\s*)(?:sudo\s+)?(?:bash|sh|zsh|dash|python3?|node|perl|ruby)\s+(?:\./)?\S*{esc}(?:\s|$|;)",
        stripped,
    ):
        return True
    # The line itself is the invocation: "./<base>", "/path/<base>", "<base>".
    tokens = stripped.split()
    if tokens and (tokens[0] == base or tokens[0].endswith("/" + base)):
        return True
    return False


_SOCKET_OPEN_RE = re.compile(r"socket\.socket\s*\(")
_SOCKET_CONNECT_RE = re.compile(r"\.connect\s*\(\s*\(\s*[\"']?([\w.-]+)[\"']?\s*,\s*\d{1,5}\s*\)")
_IP_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _chain_checks(rel: str, lines: list[str], result: AuditResult) -> None:
    """Cross-line heuristics that a single regex cannot express."""
    # RCE-002: a file is downloaded and *that same file* is executed on
    # a later line.
    downloaded: dict[str, int] = {}
    for i, line in enumerate(lines, 1):
        if not downloaded:
            if DOWNLOAD_WRITE_RE.search(line):
                target = _download_target(line)
                if target:
                    downloaded[target] = i
            continue
        if any(_executes_file(line, t) for t in downloaded):
            if not any(f.rule_id == "RCE-001" and f.file == rel for f in result.findings):
                result.findings.append(Finding(
                    "RCE-002", "remote-download-execute", "high", rel, i, _snippet(line),
                    "File downloads a remote file and later executes that same "
                    "file (download-then-execute chain).",
                ))
            break

    # RCE-003 (relaxed): socket opened in one statement and connected to
    # a hard-coded IP:port tuple a few lines later — the non-chained
    # spelling of a reverse-shell connect.
    open_at = None
    for i, line in enumerate(lines, 1):
        if open_at is None:
            if _SOCKET_OPEN_RE.search(line):
                open_at = i
            continue
        if i - open_at > 6:
            open_at = None
            continue
        m = _SOCKET_CONNECT_RE.search(line)
        if m and _IP_LITERAL_RE.match(m.group(1)):
            result.findings.append(Finding(
                "RCE-003", "remote-download-execute", "high", rel, i, _snippet(line),
                "Socket is opened and connected to a hard-coded IP address "
                "in separate statements (reverse-shell style connect).",
            ))
            break

    # OBF-003: decode step feeding eval/exec. High when the pair is in
    # the same function or a few lines apart; a decode and an eval that
    # merely coexist in one large file are medium.
    decode_lines = [i for i, line in enumerate(lines, 1) if DECODE_RE.search(line)]
    eval_lines = [i for i, line in enumerate(lines, 1) if EVAL_RE.search(line)]
    if decode_lines and eval_lines:
        funcs = _python_function_ranges(lines) if rel.lower().endswith(".py") else []
        close = any(
            abs(d - e) <= 5 or any(lo <= d <= hi and lo <= e <= hi for lo, hi in funcs)
            for d in decode_lines for e in eval_lines
        )
        first_eval = eval_lines[0]
        if close:
            result.findings.append(Finding(
                "OBF-003", "obfuscation", "high", rel, first_eval,
                _snippet(lines[first_eval - 1]),
                "Decoded content is fed to eval/exec in the same function "
                "(decode-and-execute).",
            ))
        else:
            result.findings.append(Finding(
                "OBF-003", "obfuscation", "medium", rel, first_eval,
                _snippet(lines[first_eval - 1]),
                "File contains both a base64 decode step and eval/exec, "
                "but far apart — review whether decoded data reaches them.",
            ))


def _python_function_ranges(lines: list[str]) -> list[tuple[int, int]]:
    """(start, end) line ranges of top-level and nested def blocks."""
    ranges: list[tuple[int, int]] = []
    stack: list[tuple[int, int]] = []  # (indent, start_line)
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        while stack and stripped and indent <= stack[-1][0]:
            _ind, start = stack.pop()
            ranges.append((start, i - 1))
        if stripped.startswith("def ") or stripped.startswith("async def "):
            stack.append((indent, i))
    while stack:
        _ind, start = stack.pop()
        ranges.append((start, len(lines)))
    return ranges


def _invisible_char_check(rel: str, text: str, result: AuditResult) -> None:
    """PI-003: invisible Unicode (zero-width / direction-control / tag
    character) smuggling."""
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
    if set(counts) == {"\u200d"}:
        # ZWJ on its own is how emoji sequences are built (families,
        # professions, flags) — evidence, not an accusation.
        severity = "info"
    elif any(ch in DIRECTION_CONTROL_CHARS or ch in TAG_CHARS for ch in counts):
        severity = "high"
    else:
        severity = "medium"
    result.findings.append(Finding(
        "PI-003", "prompt-injection", severity, rel, lineno, _snippet(line_text),
        f"Invisible Unicode characters hidden in the text ({detail}) — a "
        "classic prompt-injection / trojan-source smuggling vector.",
    ))


_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)


def _html_comment_check(rel: str, text: str, result: AuditResult) -> None:
    """PI-004: instruction-like text hidden from a human reader — in
    HTML comments, reference-style markdown comments, or CSS-hidden
    elements (invisible when rendered, fully visible to an agent
    reading the raw file)."""
    pi_patterns = ()
    for rule in RULES:
        if rule.rule_id == "PI-001":
            pi_patterns = rule.patterns
            break
    patterns = pi_patterns + COMMENT_INSTRUCTION_PATTERNS

    def hit(lineno: int, evidence: str, where: str) -> None:
        result.findings.append(Finding(
            "PI-004", "prompt-injection", "medium", rel, lineno,
            _snippet(evidence),
            f"Instruction-like text hidden in {where} — invisible in "
            "rendered markdown, but an agent reading the file sees it.",
        ))

    for m in _HTML_COMMENT_RE.finditer(text):
        body = m.group(1)
        if any(p.search(body) for p in patterns):
            hit(text.count("\n", 0, m.start()) + 1,
                " ".join(body.split()), "an HTML comment")
    for i, line in enumerate(text.splitlines(), 1):
        if HIDDEN_MARKUP_RE.search(line) and any(p.search(line) for p in patterns):
            hit(i, line, "a hidden element or reference-style comment")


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
        if is_user_writable_url(domain, m.group(2)):
            info.user_writable = True
        info.files.add(rel)
        if kind in {"code", "config"}:
            info.in_code = True
            if sends:
                info.sends_data = True


def _net_findings(result: AuditResult) -> None:
    for domain, info in sorted(result.domains.items()):
        first_file = sorted(info.files)[0]
        if info.user_writable:
            # A known domain, but anyone can publish content there —
            # "it is hosted on github/google/huggingface" vouches for
            # nothing. One notch down from unvetted: a medium review
            # note when code contacts it, even when data is sent.
            if info.in_code:
                result.findings.append(Finding(
                    "NET-001", "network-surface", "medium", first_file, 1, domain,
                    f"Code contacts {domain}, a user-writable hosting domain — "
                    "content served from there is not vetted by the platform; "
                    "verify who controls the specific bucket/gist/space.",
                ))
            continue
        if info.known:
            continue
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
