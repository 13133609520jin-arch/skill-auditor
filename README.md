# skill-auditor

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
| RCE-001 / RCE-002 | Remote download & execute | `curl \| bash`, `bash <(curl …)`, `iwr \| iex`, download-then-execute chains |
| SENS-001 / SENS-002 | Sensitive reads | Browser cookie stores, `~/.ssh`, credential files, `.env`, secret-named environment variables |
| NET-001 / NET-002 | Network surface | Full domain inventory; unvetted domains in code; data being POSTed/uploaded to unvetted domains |
| DEST-001 / DEST-002 | Destructive operations | `rm -rf` aimed at home/root paths, `sudo`, `rmtree`, `Remove-Item -Recurse -Force` |
| OBF-001…003 | Obfuscation | Long base64/hex blobs, `eval`/`exec`, decode-and-execute combinations |
| HOOK-001…003 | Install hooks | Shipped `install.*` scripts, npm `postinstall` hooks, copy that asks the user to hand over cookies/accounts/passwords |

Two design details worth knowing:

- **Negation guard.** Instruction files often state guardrails in the same
  words as the abuse ("this skill will never ask for your cookie"). Lines
  that prohibit a behaviour are not flagged for it.
- **Medium findings don't block.** An unvetted API domain mentioned in code
  is reported for review, but only high-risk patterns (remote execution,
  credential reads, data exfiltration, …) flip the verdict to *issues found*.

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
rejected here (use the CLI for GitHub repos).

中文：本工具也可作为 MCP 服务器运行，AI 可直接调用它审计 skill。安装
`pip install "skill-auditor[mcp]"` 后，用 `claude mcp add skill-auditor --
skill-auditor-mcp` 注册到 Claude Code，即可通过 `audit_skill`（完整审计，
返回三态结论与逐条证据）和 `audit_summary`（一句话结论＋计数）两个工具
调用；核心审计器仍保持零依赖，MCP SDK 只是可选附加项。

## Samples

`samples/` contains three self-made fixtures that double as test data:

- `clean-skill/` — offline text tool → ✅ verified OK
- `remote-exec-skill/` — `curl | bash` installer → ⚠️ issues found (RCE-001)
- `cookie-reader-skill/` — reads the Chrome cookie store → ⚠️ issues found (SENS-001)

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
and not a proof of safety. It cannot see runtime behaviour, payload content
behind short URLs, or risks in binary files (they are listed as skipped).
A "verified OK" verdict means *no known-bad pattern was found in a complete
scan*, and the report says exactly that.

## Development

```bash
python -m unittest discover -s tests -v
```

## 中文说明

`skill-auditor` 是一个给 AI Agent Skill 用的装前静态安全审计器：输入本地
skill 目录或 GitHub 仓库地址，扫描 SKILL.md、全部脚本与配置文件，检查远程
下载执行、Cookie/密钥读取、未知域名外发、破坏性删除、混淆载荷、安装钩子
六类风险，输出三态结论（已核实可装／发现问题／未能核实）并附文件:行号级
证据，支持 Markdown 与 JSON 报告。纯 Python 标准库实现，零依赖。规则来自
作者本人实际执行过的第三方 skill 审计流程（女娲、aihot、last30days、
blogger-distiller 等真实案例）。

## About

Built with AI assistance. The value is in the rule set and the verdict
logic, which come from the author's real skill-auditing workflow — the same
checklist, run by hand, that this tool now runs in seconds.

## License

MIT
