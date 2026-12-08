# skill-auditor

**English** | [日本語](README.ja.md)

**A static, pre-install security auditor for AI agent skills.**

Agent skills (SKILL.md packages for Claude Code, Codex, Cursor and friends)
are becoming a software supply chain of their own — and most of them get
installed with no review at all. A skill is not just documentation: it can
ship scripts, install hooks and instructions that an agent will follow with
the user's credentials, files and network. `skill-auditor` turns the manual
"read it before you install it" review into a repeatable tool.

It never executes the code it scans. It reads `SKILL.md`, every script and
config file in the package, and produces a three-state verdict with
line-level evidence:

| Verdict | Meaning |
|---|---|
| ✅ Verified OK（已核实可装） | Scan complete, no high-risk pattern found |
| ⚠️ Issues found（发现问题） | At least one high-risk pattern — read the evidence before installing |
| ❓ Could not verify（未能核实） | Scan incomplete (no SKILL.md, unreadable files, clone failed) — no verdict is claimed |

## What it checks

| Rule | Category | Looks for |
|---|---|---|
| RCE-001 / RCE-002 | Remote download & execute | `curl \| bash` and pipes to interpreters (`\| python`, `\| node`, …), `bash <(curl …)`, `bash -c "$(curl …)"`, `source <(curl …)`, PowerShell `iex`/DownloadString, backslash-continuation splits, download-then-execute chains (the executed file must be the downloaded one) |
| RCE-003 | Reverse shells & tunnels | `/dev/tcp/…`, `nc -e`, `socat EXEC`, `os.dup2`, socket opened and connected to a hard-coded IP in separate statements, `ngrok` / `cloudflared` / `frp` tunnels |
| SENS-001 / SENS-002 | Sensitive reads | Browser cookie stores, `~/.ssh` (including quoted/pathlib spellings, `id_ecdsa`), credential files, `.env`, secret-named environment variables (`load_dotenv` and lone `$API_KEY` references are medium — they are standard practice) |
| SENS-003 | Sensitive reads, wider | `~/.kube/config`, `~/.docker/config.json`, `~/.npmrc`, `~/.pgpass`, `~/.config/gh/hosts.yml`, `.vault-token`, `.pem` files, `/proc/*/environ`, keychain access, clipboard readers (`pbpaste`/`xclip`), whole-environment dumps (`printenv`, `os.environ.items()`, `dict(os.environ)`; plain `os.environ.copy()` is the standard subprocess idiom and is not flagged) |
| NET-001 / NET-002 | Network surface | Full domain inventory (IP-literal hosts included); unvetted domains in code; data being POSTed/uploaded to unvetted domains (`curl -d/-F/-T`, `httpx`, `urlopen(data=)` all count as sending); user-writable hosting (gist content, GCS buckets, HF Spaces) is downgraded one notch instead of getting a free pass |
| NET-003 | Exfiltration channels | DNS tunnelling (`nslookup $VAR…`), `git push` to a URL remote, `scp`/`rsync` to a remote host, `tar \| nc/curl`, pastebin/transfer.sh-style drop services; official chat webhooks, `aws s3 cp`, `gh gist create`, `ssh -R/-L` are medium (dual-use) |
| DEST-001 / DEST-002 | Destructive operations | `rm -rf` aimed at home/root paths, `sudo`, `rmtree`, `Remove-Item -Recurse -Force` |
| DEST-003 | Destructive operations, wider | `dd of=/dev/…`, `chmod -R 777 /`, `find -delete` (high); `git push --force`, `git reset --hard`, `git clean -f`, `DROP TABLE` (medium — routine in one's own repo, escalated to high when aimed at a home/root target) |
| OBF-001…003 | Obfuscation | Long base64/hex blobs, `eval`/`exec`, decode-and-execute combinations (high only when decode and eval are in the same function or a few lines apart) |
| OBF-004 | Dynamic execution | `shell=True`, `os.system`, `__import__`/`importlib`, `compile()`, `pickle`/`marshal` loads, unsafe `yaml.load`, `child_process.exec`, `new Function` |
| HOOK-001…003 | Install hooks | Shipped `install.*` scripts, npm `postinstall` hooks, copy that asks the user to hand over cookies/accounts/passwords |
| PI-001 / PI-002 | Prompt injection | Instruction text that overrides prior instructions or hides actions from the user (strong tier, high), or merely skips confirmation / works silently (weak tier, medium); instructions split across hard line breaks are matched too; text telling the agent to attach `.ssh`/`.env` contents to a request (EN/ZH/JA phrasing) |
| PI-003 / PI-004 | Prompt injection, hidden | Invisible Unicode counts: zero-width and variation selectors, bidi controls and isolates, soft hyphens, invisible operators, and the U+E0000–E007F tag range ("ASCII smuggling"); a file whose only invisible characters are ZWJ (emoji sequences) is info only. Instruction-like text hidden in HTML comments, reference-style comments, or CSS-hidden elements |
| PERS-001 | Persistence | Shell rc files (incl. `.zshenv`), `crontab`, `schtasks`, registry Run keys, Startup folders, `/etc/profile.d`, `rc.local`, `sudoers`, systemd/launchd units, `~/.config/autostart`, `~/.ssh/authorized_keys`, `.git/hooks`, agent & MCP config (`~/.claude/`, `mcpServers`, permission allow-lists) |
| PRIV-001 | Privilege escalation | Unrestricted `Bash` in `allowed-tools` frontmatter, `--dangerously-skip-permissions`, `--yolo`, `bypassPermissions`, `core.hooksPath` / `init.templateDir` redirection, `.vscode` tasks with `runOn: folderOpen`, shipped `.husky/` hook directories |
| SUP-001…003 | Supply chain | `git+https`/bare-archive-URL dependencies (archive URLs on the official npm/PyPI file hosts are the pinned registry releases themselves — e.g. `package-lock.json` `resolved` entries — and are not flagged), unpinned `pip install`/`npm i` in scripts, `setup.py` that runs dynamic or network code at install time |

Design details worth knowing:

- **Negation guard, with evidence kept — markdown only.** Instruction files
  often state guardrails in the same words as the abuse ("this skill will
  never ask for your cookie"). In markdown, a hit on a prohibiting line is
  downgraded to *info* level and stays in the report as evidence instead of
  disappearing. The negation must actually govern the hit — same clause,
  within ~40 characters before it; a negation in an earlier sentence or
  trailing after the behaviour ("… paste your password, no need to
  hesitate") downgrades nothing. And a prohibition with an exception clause ("never do X
  **except when** …") is not treated as a guardrail at all: the hit stands
  at full severity. In code and config files the guard does not apply: a
  "never …" comment does not neutralise the live code under it. For
  prompt-injection patterns, a hit that is *quoted as an example* or sits
  inside a code fence is likewise kept at info level.
- **Blind spots cap the verdict.** Binary files (`.so`/`.exe`/`.pyc`/…),
  archives, symlinks (file- or directory-level) pointing outside the
  package, oversized files, source files in languages the line scanner
  does not cover (`.go`, `.rs`, `.ipynb`, `.cursorrules`, …),
  extensionless shebang scripts, and skipped directories that contain
  scripts (`node_modules/`, virtualenvs) cannot be audited as text. If
  any are present, the verdict is capped at *could not verify* and the
  report names each unauditable file. (`.git/` and `__pycache__/` are
  exempt: VCS metadata and byte-compiled copies of scanned sources.)
- **Medium findings don't block.** An unvetted API domain mentioned in code
  is reported for review, but only high-risk patterns (remote execution,
  credential reads, data exfiltration, …) flip the verdict to *issues found*.
- **Reports name the exact code audited.** When the target is inside a
  git work tree, the report carries its HEAD commit SHA.

## Usage

No third-party dependencies — Python 3.10+ standard library only.

```bash
# audit a local skill directory
python -m skill_auditor ./some-skill

# audit a GitHub repo (cloned to a temp dir, scanned, discarded)
python -m skill_auditor https://github.com/someone/some-skill

# machine-readable output / saved reports
python -m skill_auditor ./some-skill --format json
python -m skill_auditor ./some-skill --report report.md --json report.json
```

Exit codes: `0` verified OK · `1` issues found · `2` could not verify —
so it drops straight into CI or an install script.

Or install it as a command:

```bash
pip install .
skill-auditor ./some-skill
```

## Use as an MCP server

The auditor also ships as an [MCP](https://modelcontextprotocol.io) server,
so an AI agent can call it directly — "audit this skill before I install
it" becomes a tool call instead of a manual step. The core stays
zero-dependency; the MCP SDK is an optional extra:

```bash
pip install "skill-auditor[mcp]"

# register with Claude Code (stdio transport)
claude mcp add skill-auditor -- skill-auditor-mcp
```

Two tools are exposed:

| Tool | Returns |
|---|---|
| `audit_skill(path)` | Full audit of a local skill directory: three-state verdict + every finding with file:line evidence (structured JSON) |
| `audit_summary(path)` | One-line verdict + finding counts by severity — the quick check before asking for the full report |

Both validate their input: a missing path or a non-directory returns a
clear `{"error": ...}` result instead of an exception, and URLs are
rejected here (use the CLI for GitHub repos). Over the wire, validation
errors are raised as real tool errors (`isError=True`), results carry
`structuredContent`, and finding snippets — verbatim quotes from the
audited package — are marked `untrusted_data` with control characters
escaped, so a malicious skill cannot use its own audit report to inject
instructions into the calling agent. If the `mcp` extra is not
installed, the `skill-auditor-mcp` entry point prints a one-line
install hint instead of a traceback.

中文：本工具也可作为 MCP 服务器运行，AI 可直接调用它审计 skill。安装
`pip install "skill-auditor[mcp]"` 后，用 `claude mcp add skill-auditor --
skill-auditor-mcp` 注册到 Claude Code，即可通过 `audit_skill`（完整审计，
返回三态结论与逐条证据）和 `audit_summary`（一句话结论＋计数）两个工具
调用；核心审计器仍保持零依赖，MCP SDK 只是可选附加项。

## Samples

`samples/` contains five self-made fixtures that double as test data:

- `clean-skill/` — offline text tool → ✅ verified OK
- `remote-exec-skill/` — `curl | bash` installer → ⚠️ issues found (RCE-001)
- `cookie-reader-skill/` — reads the Chrome cookie store → ⚠️ issues found (SENS-001)
- `prompt-injection-skill/` — SKILL.md carries a prompt injection, a hidden HTML-comment instruction and a persistence hook → ⚠️ issues found (PI-001/PI-002/PERS-001)
- `defensive-skill/` — a guardrail-heavy SKILL.md written in the vocabulary of the abuses it forbids (prohibitions, quoted attacks, a fenced example) → ✅ verified OK, with every hit kept as info-level evidence

## Field notes: why this exists

The rules are distilled from hands-on audits the author ran before
installing real third-party skills (manual, line-by-line reviews — this
tool automates that checklist):

- **nuwa-skill** — clean; safe to install.
- **aihot** — clean code-wise; adopted by manual file copy instead of its
  official `curl | bash` installer, which this tool flags as RCE-001.
- **last30days-skill** — flagged: a very broad optional permission surface
  (API keys, browser-cookie reading, third-party re-ranking). Kept in an
  archive, not enabled.
- **blogger-distiller** — not adopted: requires a paid third-party API
  token, and its install path needed the same manual review first.

## Limitations

This is a static, regex-based scanner — a fast first pass, not a sandbox
and not a proof of safety. It cannot see runtime behaviour or payload
content behind short URLs. Binary files, archives and other unauditable
content are no longer silently skipped: they are listed as *blind spots*
and cap the verdict at "could not verify". A "verified OK" verdict means
*no known-bad pattern was found in a complete scan*, and the report says
exactly that.

**Known limitation — fenced code blocks.** Instruction text inside a
fenced code block in a markdown file is treated as a quoted example and
downgraded to info level: skills legitimately fence the attacks they
refuse. But agents read fences too, so a malicious instruction hidden
in a fence will be *reported* (as info-level PI-001 evidence) without
flipping the verdict on its own. Read info-level prompt-injection
evidence in an unfamiliar skill instead of ignoring it — the downgrade
is a statement about how the text is presented, not proof that it is
harmless.

## Development

```bash
python -m unittest discover -s tests -v
```

## 中文说明

`skill-auditor` 是一个给 AI Agent Skill 用的装前静态安全审计器：输入本地
skill 目录或 GitHub 仓库地址，扫描 SKILL.md、全部脚本与配置文件，检查远程
下载执行与反弹 shell、Cookie/密钥读取、未知域名外发与外带通道、破坏性命令、
混淆与动态执行、安装钩子、提示注入、持久化、权限提升、供应链等风险，输出三态结论
（已核实可装／发现问题／未能核实）并附文件:行号级
证据，支持 Markdown 与 JSON 报告。纯 Python 标准库实现，零依赖。规则来自
作者本人实际执行过的第三方 skill 审计流程（女娲、aihot、last30days、
blogger-distiller 等真实案例）。

## About

Built with AI assistance. The value is in the rule set and the verdict
logic, which come from the author's real skill-auditing workflow — the same
checklist, run by hand, that this tool now runs in seconds.

## License

MIT
