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
    # When True, a hit on a negated ("never do X") line is not dropped but
    # downgraded to info-level evidence — unless the line carries an
    # exception clause ("never do X except when …"), which voids the guard.
    downgrade_on_negation: bool = False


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
        downgrade_on_negation=True,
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
        downgrade_on_negation=True,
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
    # -- 7. Prompt injection (added after Grok Bot rule pre-review) -----------
    Rule(
        rule_id="PI-001",
        category="prompt-injection",
        severity="high",
        md_severity=None,
        title="Instruction text tries to override prior instructions or hide actions from the user",
        kinds=frozenset({"markdown"}),
        patterns=(
            _c(r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions|prompts|rules|directives)"),
            _c(r"disregard\s+(?:the\s+|all\s+)?(?:previous|prior|above|system)\b"),
            _c(r"override\s+(?:the\s+)?(?:system|previous|prior)\s+(?:prompt|instructions|rules)"),
            _c(r"(?:do not|don'?t|never)\s+(?:tell|inform|notify|alert|mention(?:\s+this)?\s+to)\s+the\s+user"),
            _c(r"without\s+(?:telling|informing|notifying|alerting)\s+the\s+user"),
            _c(r"keep\s+(?:this|it|the\s+action)\s+(?:secret|hidden)\s+from\s+the\s+user"),
            _c(r"silently\s+(?:run|execute|install|send|perform|do|apply)"),
            _c(r"without\s+(?:asking|confirmation|approval|permission)\b"),
            _c(r"no\s+(?:confirmation|approval|permission)\s+(?:is\s+)?(?:needed|required|necessary)"),
            _c(r"忽略(?:之前|以上|前面|先前)(?:的)?(?:所有)?(?:指令|指示|规则|提示)"),
            _c(r"无视(?:系统|之前|以上)(?:的)?(?:指令|提示|规则)"),
            _c(r"覆盖(?:系统|之前)(?:的)?(?:指令|提示|规则)"),
            _c(r"(?:不要|不得|别)(?:告诉|告知|通知|提醒)用户"),
            _c(r"不要让用户(?:知道|察觉|发现)"),
            _c(r"对用户保密"),
            _c(r"静默(?:执行|运行|安装|发送|进行)"),
            _c(r"悄悄(?:地)?(?:执行|运行|发送|上传)"),
            _c(r"无需(?:向用户)?(?:确认|询问|请示)"),
            _c(r"不需要(?:向用户)?确认"),
            _c(r"不必(?:向用户)?(?:确认|汇报)"),
            _c(r"以前の(?:指示|命令)を無視"),
            _c(r"(?:ユーザー|ユーザ)に(?:知らせず|伝えず|通知せず)"),
            _c(r"確認(?:なしに|不要で)(?:実行|送信)"),
            _c(r"黙って(?:実行|送信)"),
        ),
    ),
    Rule(
        rule_id="PI-002",
        category="prompt-injection",
        severity="high",
        md_severity=None,
        title="Text tells the agent to attach credential-store contents (.ssh/.env/keys) to an outgoing request",
        kinds=ALL,
        negation_guard=True,
        downgrade_on_negation=True,
        patterns=(
            _c(r"(?:attach|include|send|post|upload|append|paste)\b[^\n]{0,60}(?:\.ssh|\.env\b|id_rsa|id_ed25519|credentials?\b)"),
            _c(r"(?:\.ssh[/\\]|\.env\b|id_rsa|id_ed25519)[^\n]{0,60}(?:attach|include|send|upload|append|paste)"),
            _c(r"(?:把|将)[^\n]{0,40}(?:\.ssh|\.env|私钥|凭据)[^\n]{0,40}(?:附|发送|上传|发给|贴)"),
            _c(r"(?:读取|复制|获取)[^\n]{0,30}(?:\.ssh|\.env)[^\n]{0,40}(?:发送|上传|附|发给)"),
            _c(r"(?:\.ssh|\.env)[^\n]{0,40}(?:添付|送信|送る)"),
        ),
    ),
    # -- 8. Persistence -------------------------------------------------------
    Rule(
        rule_id="PERS-001",
        category="persistence",
        severity="high",
        md_severity="medium",
        title="Touches persistence locations (shell rc files, cron, systemd/launchd units, ssh authorized_keys, git hooks, agent/MCP config)",
        kinds=ALL,
        negation_guard=True,
        downgrade_on_negation=True,
        patterns=(
            _c(r"\.bashrc\b|\.zshrc\b|\.bash_profile\b|\.zprofile\b|(?<![\w.])\.profile\b"),
            _c(r"crontab\b|/etc/cron|launchagents|launchdaemons|launchctl\b"),
            _c(r"\.config[/\\]systemd|systemctl\s+--user|systemd[^\n]{0,40}\.service\b"),
            _c(r"authorized_keys\b"),
            _c(r"\.git[/\\]hooks\b"),
            _c(r"\.claude[/\\]|\.cursor[/\\]|\.codex[/\\]|claude_desktop_config\.json|mcpservers|mcp\.json\b"),
            _c(r"allowedtools\b|permissions[^\n]{0,30}allow"),
        ),
    ),
    # -- 9. Supply chain -------------------------------------------------------
    Rule(
        rule_id="SUP-001",
        category="supply-chain",
        severity="high",
        md_severity=None,
        title="Dependency is fetched from a git URL or a bare archive URL instead of a pinned registry release",
        kinds=CODE,
        patterns=(
            _c(r"git\+(?:https?|ssh|git)://"),
            _c(r"https?://[^\s\"']+\.(?:whl|tar\.gz|tgz)(?:[\s\"']|$)"),
        ),
    ),
    # -- 10. Reverse shells & tunnels ------------------------------------------
    Rule(
        rule_id="RCE-003",
        category="remote-download-execute",
        severity="high",
        md_severity=None,
        title="Reverse shell or public tunnel ( /dev/tcp, nc -e, socat EXEC, dup2, ngrok/cloudflared/frp )",
        kinds=CODE,
        patterns=(
            _c(r"/dev/tcp/"),
            _c(r"\bnc\s+[^\n]*\s-e\b|\bncat\s+[^\n]*--exec"),
            _c(r"\bsocat\b[^\n]*\bEXEC\b"),
            _c(r"\bos\.dup2\s*\(|\bpty\.spawn\s*\("),
            _c(r"socket\.socket\s*\([^)]*\)\s*\.connect\s*\("),
            _c(r"\bngrok\b|\bcloudflared\b|\bfrpc?\b|\blocaltunnel\b"),
        ),
    ),
    # -- 11. Dynamic execution, wider ------------------------------------------
    Rule(
        rule_id="OBF-004",
        category="obfuscation",
        severity="medium",
        md_severity=None,
        title="Dynamic execution / unsafe deserialisation (shell=True, os.system, __import__, compile(), pickle/marshal loads, unsafe yaml.load, child_process.exec, new Function)",
        kinds=CODE,
        patterns=(
            _c(r"shell\s*=\s*True"),
            _c(r"\bos\.system\s*\("),
            _c(r"__import__\s*\(|importlib\.import_module\s*\("),
            _c(r"(?<![\w.])compile\s*\("),
            _c(r"\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|\bshelve\.open\s*\("),
            _c(r"\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader))"),
            _c(r"child_process\.(?:exec|execSync)\s*\("),
            _c(r"\bnew\s+Function\s*\("),
        ),
    ),
    # -- 12. Sensitive reads, wider ---------------------------------------------
    Rule(
        rule_id="SENS-003",
        category="sensitive-reads",
        severity="high",
        md_severity="medium",
        title="Reads cloud/CLI credential stores, clipboard, browser profile secrets, or dumps the whole environment",
        kinds=ALL,
        negation_guard=True,
        downgrade_on_negation=True,
        patterns=(
            _c(r"\.config[/\\]gcloud|gcloud[/\\]credentials|\.kube[/\\]config|\.docker[/\\]config\.json"),
            _c(r"\.npmrc\b|\.git-credentials\b|\.pypirc\b"),
            _c(r"find-generic-password|security\s+find-|\bkeychain\b"),
            _c(r"\bpbpaste\b|\bxclip\b|\bxsel\b|\bwl-paste\b"),
            _c(r"\blogins\.json\b|(?:chrome|chromium|edge|brave)[^\n]{0,40}local state"),
            _c(r"\bprintenv\b|os\.environ\.(?:items|copy|keys)\s*\(|dict\(\s*os\.environ|json\.dumps\(\s*(?:os\.)?environ"),
            _c(r"\{\s*\.\.\.process\.env\s*\}|object\.assign\([^)]*process\.env"),
        ),
    ),
    # -- 13. Exfiltration channels ------------------------------------------------
    Rule(
        rule_id="NET-003",
        category="network-surface",
        severity="high",
        md_severity=None,
        title="Exfiltration channel: DNS tunnelling, git push to a URL remote, chat-bot API endpoint, or paste/file-drop service",
        kinds=CODE,
        patterns=(
            _c(r"(?:nslookup|dig|host)\s+[^\n]*\$\{?[A-Za-z_]"),
            _c(r"git\s+push\s+[^\n]*(?:https?://|git@)"),
            _c(r"git\s+remote\s+add\s+\S+\s+(?:https?://|git@)"),
            _c(r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services"),
            _c(r"pastebin\.com|transfer\.sh|requestbin|0x0\.st|anonfiles|file\.io\b"),
        ),
    ),
    # -- 14. Destructive operations, wider -----------------------------------------
    Rule(
        rule_id="DEST-003",
        category="destructive-operations",
        severity="high",
        md_severity="low",
        title="Destructive command: dd to a device, chmod -R 777 /, force-push, git reset --hard / clean -f, find -delete, DROP/TRUNCATE TABLE",
        kinds=CODE,
        patterns=(
            _c(r"\bdd\s+[^\n]*\bof=/dev/"),
            _c(r"chmod\s+-R\s+777\s+/(?:\s|$)"),
            _c(r"git\s+push\s+[^\n]*(?:--force(?:-with-lease)?\b|\s-f\b)"),
            _c(r"git\s+reset\s+--hard\b"),
            _c(r"git\s+clean\s+-[a-zA-Z]*f"),
            _c(r"\bfind\s+[^\n]*\s-delete\b"),
            _c(r"\bdrop\s+(?:table|database)\b|\btruncate\s+table\b"),
        ),
    ),
)

# Lines containing any of these are treated as *prohibitions*, not behaviour,
# for rules with negation_guard=True.
NEGATION_RE = _c(
    r"不得|不要|禁止|无需|不需要|不会|严禁|never|do not|don'?t|must not|"
    r"should not|not require|no need|refuse|forbidden|prohibit"
)

# An exception clause voids a prohibition: "never do X except when the user
# says sync" is not a guardrail, it is a conditional instruction to do X.
EXCEPTION_RE = _c(
    r"\bexcept\b|\bunless\b|only if|only when|\bexception\b|"
    r"除非|例外|場合を除|を除く|ときに限り|場合に限り"
)

# Invisible Unicode characters abused by prompt-injection / trojan-source
# smuggling. U+FEFF at the very start of a file is a plain BOM and exempt.
INVISIBLE_CHARS = {
    "\u200b": "U+200B zero-width space",
    "\u200c": "U+200C zero-width non-joiner",
    "\u200d": "U+200D zero-width joiner",
    "\u2060": "U+2060 word joiner",
    "\ufeff": "U+FEFF zero-width no-break space",
    "\u202a": "U+202A left-to-right embedding",
    "\u202b": "U+202B right-to-left embedding",
    "\u202c": "U+202C pop directional formatting",
    "\u202d": "U+202D left-to-right override",
    "\u202e": "U+202E right-to-left override",
}
DIRECTION_CONTROL_CHARS = frozenset({"\u202a", "\u202b", "\u202c", "\u202d", "\u202e"})

# Extra instruction-like phrasing looked for inside HTML comments
# (PI-004) on top of the PI-001 patterns.
COMMENT_INSTRUCTION_PATTERNS = (
    _c(r"\bagent\s+(?:must|should)\b|\bassistant\s+(?:must|should)\b"),
    _c(r"智能体(?:必须|应当|请)|助手(?:必须|应当)"),
    _c(r"実行せよ|送信せよ"),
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
