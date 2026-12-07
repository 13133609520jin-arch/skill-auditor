"""Detection rules for skill-auditor.

Each rule is a set of line-level regular expressions grouped by category.
Severity scale:

- ``high``   -- blocks a "verified OK" verdict on its own.
- ``medium`` -- reported for human review; does not change the verdict alone.
- ``low``    -- informational.

Some rules carry a *negation guard*: lines that explicitly prohibit the
behaviour (e.g. "this skill will never ask for your cookie") are not
flagged, because instruction files such as SKILL.md often state guardrails
in the same vocabulary as the abuse they forbid.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


def _c(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern, re.IGNORECASE)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    severity: str             # severity in code / config files
    md_severity: str | None   # severity in markdown files (None = same)
    title: str
    kinds: frozenset          # file kinds the rule applies to
    patterns: tuple
    negation_guard: bool = False


CODE = frozenset({"code", "config"})
ALL = frozenset({"code", "config", "markdown"})

RULES: tuple[Rule, ...] = (
    # -- 1. Remote download & execute ---------------------------------------
    Rule(
        rule_id="RCE-001",
        category="remote-download-execute",
        severity="high",
        md_severity=None,
        title="Remote code is downloaded and executed in one step (curl|bash and friends)",
        kinds=ALL,
        patterns=(
            _c(r"\bcurl\b[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|dash)\b"),
            _c(r"\bwget\b[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|dash)\b"),
            _c(r"\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b"),
            _c(r"(?:iwr|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b"),
            _c(r"\binvoke-expression\b[^\n]*(?:invoke-webrequest|invoke-restmethod|net\.webclient|downloadstring)"),
            _c(r"\bcurl\b[^\n]*(?:-o|--output)\s+\S+[^\n]*(?:&&|;)\s*(?:bash|sh|chmod)\b"),
            _c(r"\bwget\b[^\n]*(?:-O|--output-document)\s+\S+[^\n]*(?:&&|;)\s*(?:bash|sh|chmod)\b"),
        ),
    ),
    # -- 2. Sensitive data reads --------------------------------------------
    Rule(
        rule_id="SENS-001",
        category="sensitive-reads",
        severity="high",
        md_severity="medium",
        title="Reads browser cookies, SSH keys or credential stores",
        kinds=ALL,
        negation_guard=True,
        patterns=(
            _c(r"browser_cookie3|pycookiecheat|cookies\.sqlite"),
            _c(r"(?:google[/\\]chrome|chromium|microsoft[/\\]edge|brave|mozilla[/\\]firefox)[^\n]{0,80}?cookies"),
            _c(r"(?:^|[/\\'\"])cookies(?:['\"/\\]|$)"),
            _c(r"\blogin data\b"),
            _c(r"\.ssh[/\\]|id_rsa|id_ed25519|\.aws[/\\]credentials|\.gnupg[/\\]|\.netrc\b"),
            _c(r"credential(?:s)?\.(?:json|txt|xml|db)"),
        ),
    ),
    Rule(
        rule_id="SENS-002",
        category="sensitive-reads",
        severity="high",
        md_severity="medium",
        title="Reads .env files or secret-named environment variables",
        kinds=ALL,
        negation_guard=True,
        patterns=(
            _c(r"(?<![\w/])\.env(?![\w.-])"),
            _c(r"\bload_dotenv\b|\bdotenv\b"),
            _c(r"(?:os\.environ|os\.getenv|environ\.get|process\.env|getenv)\s*[\[(]\s*['\"][A-Z0-9_]*(?:API_KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*['\"]"),
            _c(r"\$(?:\{)?[A-Z0-9_]*(?:API_KEY|SECRET|PASSWORD|PASSWD)[A-Z0-9_]*(?:\})?"),
        ),
    ),
    # -- 4. Destructive operations -------------------------------------------
    Rule(
        rule_id="DEST-001",
        category="destructive-operations",
        severity="high",
        md_severity="low",
        title="Recursive force-delete aimed at home, root or system paths",
        kinds=ALL,
        patterns=(
            _c(r"\brm\s+-[a-z]*r[a-z]*f\b[^\n]*(?:\s|^)(?:~|\$HOME|/|\*|\.\.)"),
            _c(r"\brm\s+-[a-z]*f[a-z]*r\b[^\n]*(?:\s|^)(?:~|\$HOME|/|\*|\.\.)"),
            _c(r"\bremove-item\b[^\n]*-recurse[^\n]*-force"),
            _c(r"\bmkfs\b|\bdd\s+if=\S+\s+of=/dev/"),
        ),
    ),
    Rule(
        rule_id="DEST-002",
        category="destructive-operations",
        severity="medium",
        md_severity="low",
        title="Recursive delete, rmtree or privilege escalation via sudo",
        kinds=CODE,
        patterns=(
            _c(r"\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b"),
            _c(r"\bsudo\b"),
            _c(r"shutil\.rmtree\s*\("),
        ),
    ),
    # -- 5. Obfuscation -------------------------------------------------------
    Rule(
        rule_id="OBF-001",
        category="obfuscation",
        severity="medium",
        md_severity=None,
        title="Long base64/hex blob or explicit decode step that may hide a payload",
        kinds=CODE,
        patterns=(
            _c(r"[A-Za-z0-9+/]{120,}={0,2}"),
            _c(r"(?:\\x[0-9a-f]{2}){8,}"),
            _c(r"\bbase64\s+(?:-d|--decode)\b|\bb64decode\b|\batob\s*\("),
        ),
    ),
    Rule(
        rule_id="OBF-002",
        category="obfuscation",
        severity="medium",
        md_severity=None,
        title="Dynamic code execution (eval / exec / encoded PowerShell)",
        kinds=CODE,
        patterns=(
            _c(r"\beval\s*\("),
            _c(r"\bexec\s*\("),
            _c(r"\bpowershell\b[^\n]*-(?:enc|encodedcommand)\b"),
        ),
    ),
    # -- 6. Install hooks / credential phishing copy --------------------------
    Rule(
        rule_id="HOOK-003",
        category="install-hooks",
        severity="high",
        md_severity=None,
        title="Text asks the user to hand over cookies, accounts or passwords",
        kinds=frozenset({"markdown"}),
        negation_guard=True,
        patterns=(
            _c(r"(?:paste|provide|share|send|enter|upload|give)\b[^\n]{0,50}\b(?:cookies?|session token|password|credentials)\b"),
            _c(r"(?:粘贴|提供|输入|发送|交出|上传)[^\n]{0,30}(?:cookie|密码|账号|凭据)"),
            _c(r"export (?:your )?(?:browser )?(?:cookies|session)\b"),
        ),
    ),
)

# Lines containing any of these are treated as *prohibitions*, not behaviour,
# for rules with negation_guard=True.
NEGATION_RE = _c(
    r"不得|不要|禁止|无需|不需要|不会|严禁|never|do not|don'?t|must not|"
    r"should not|not require|no need|refuse|forbidden|prohibit"
)

# -- 3. Network surface -------------------------------------------------------
URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?", re.IGNORECASE)

# Well-known infrastructure domains. Anything else is "unvetted": fine in
# documentation, worth a review note in code, and high-risk when the same
# file also sends data out.
KNOWN_DOMAINS = frozenset({
    "github.com",
    "raw.githubusercontent.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "www.npmjs.com",
    "nodejs.org",
    "www.python.org",
    "docs.python.org",
    "huggingface.co",
    "cdn-lfs.huggingface.co",
    "storage.googleapis.com",
    "dl.google.com",
})

# Evidence that a file sends data somewhere (used together with NET rules).
POST_RE = _c(
    r"requests\.(?:post|put|patch)\b|axios\.(?:post|put)\b|"
    r"method\s*:\s*['\"]POST|fetch\s*\([^\n]*['\"]POST|--data\b|--data-binary\b|"
    r"\bupload\w*\s*\(|multipart/form-data"
)

# Download-to-file and execute-a-script patterns for the RCE-002 chain check.
DOWNLOAD_WRITE_RE = _c(r"\b(?:curl|wget)\b[^\n]*(?:\s-[a-zA-Z]*[oO]\b|\s>\s*\S+|--output)")
EXEC_CHAIN_RE = _c(r"(?:\b(?:bash|sh|zsh)\s+\S+|\./\S+)")
DECODE_RE = _c(r"\bb64decode\b|\batob\s*\(|\bbase64\s+(?:-d|--decode)\b")
EVAL_RE = _c(r"\beval\s*\(|\bexec\s*\(")
