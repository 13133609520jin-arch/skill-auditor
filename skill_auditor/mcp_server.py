"""MCP server interface: lets an AI agent call the auditor directly.

Exposes the exact same scan as the CLI (no separate logic) over the
Model Context Protocol, stdio transport, using the official MCP Python
SDK. The SDK is an optional dependency — the core auditor stays
zero-dependency:

    pip install "skill-auditor[mcp]"
    skill-auditor-mcp            # or: python -m skill_auditor.mcp_server

Tools:
    audit_skill(path)    Full audit of a local skill directory:
                         three-state verdict + findings as structured data.
    audit_summary(path)  One-line verdict + finding counts, for a quick
                         yes/no before asking for the full report.

Both tools validate their input: a missing path or a path that is not a
directory returns a clear ``{"error": ...}`` result instead of raising.
"""
from __future__ import annotations

from pathlib import Path

from .report import to_dict
from .scanner import audit_target


def _validate_local_dir(path: str) -> Path | dict:
    """Return the resolved directory, or an error dict for the caller."""
    if not isinstance(path, str) or not path.strip():
        return {"error": "path is required and must be a non-empty string", "target": path}
    if path.startswith(("http://", "https://", "git@")):
        return {
            "error": "audit_skill takes a local directory; URLs are not accepted here",
            "target": path,
        }
    root = Path(path).expanduser()
    if not root.exists():
        return {"error": f"path does not exist: {path}", "target": path}
    if not root.is_dir():
        return {"error": f"path is not a directory: {path}", "target": path}
    return root


def audit_skill(path: str) -> dict:
    """Full audit of a local skill directory (verdict + findings)."""
    checked = _validate_local_dir(path)
    if isinstance(checked, dict):
        return checked
    return to_dict(audit_target(str(checked)))


def audit_summary(path: str) -> dict:
    """One-line verdict + finding counts for a local skill directory."""
    checked = _validate_local_dir(path)
    if isinstance(checked, dict):
        return checked
    result = audit_target(str(checked))
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in result.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    counts["total"] = len(result.findings)
    if result.verdict == "issues_found":
        advice = "do not install without reading the high-severity evidence first"
    elif result.verdict == "verified_ok":
        advice = "scan complete, no high-risk pattern found"
    else:
        reasons = "; ".join(result.incomplete_reasons) or "scan incomplete"
        advice = f"no verdict claimed ({reasons})"
    summary = (
        f"{result.verdict_label}: {counts['total']} finding(s) "
        f"(high {counts['high']}, medium {counts['medium']}, low {counts['low']}) "
        f"across {result.files_scanned} file(s) — {advice}."
    )
    return {
        "target": str(checked),
        "verdict": result.verdict,
        "verdict_label": result.verdict_label,
        "summary": summary,
        "counts": counts,
        "files_scanned": result.files_scanned,
    }


def build_server():
    """Create the FastMCP server with both tools registered."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:  # pragma: no cover - exercised by hand, not tests
        raise RuntimeError(
            'The MCP server needs the optional "mcp" dependency: '
            'pip install "skill-auditor[mcp]"'
        ) from exc

    server = FastMCP("skill-auditor")
    # The tool functions below reuse the module-level names, so capture
    # the core implementations from globals() before defining them.
    core_audit_skill = globals()["audit_skill"]
    core_audit_summary = globals()["audit_summary"]

    @server.tool()
    def audit_skill(path: str) -> dict:
        """Run a full static security audit on a local skill directory.

        Returns the three-state verdict (verified_ok / issues_found /
        unverifiable) plus every finding with file:line evidence.
        """
        return core_audit_skill(path)

    @server.tool()
    def audit_summary(path: str) -> dict:
        """Quick verdict for a local skill directory: one-line summary
        plus finding counts by severity, without the full evidence list."""
        return core_audit_summary(path)

    return server


def main() -> None:
    build_server().run(transport="stdio")


if __name__ == "__main__":
    main()
