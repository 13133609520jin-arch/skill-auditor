"""Tests for the MCP server interface.

The tool functions are tested directly (no SDK needed). One smoke test
spawns the real server as a subprocess and speaks MCP to it
(initialize + tools/list + one call); it is skipped when the optional
``mcp`` dependency is not installed.

Run from the repository root:  python -m unittest discover -s tests -v
"""
import asyncio
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from skill_auditor import mcp_server

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"

try:
    import mcp  # noqa: F401
    HAS_MCP = True
except ImportError:
    HAS_MCP = False


class AuditSkillToolTests(unittest.TestCase):
    def test_clean_sample_verified_ok(self):
        data = mcp_server.audit_skill(str(SAMPLES / "clean-skill"))
        self.assertEqual(data["verdict"], "verified_ok")
        self.assertEqual(data["findings"], [])

    def test_remote_exec_sample_issues_found(self):
        data = mcp_server.audit_skill(str(SAMPLES / "remote-exec-skill"))
        self.assertEqual(data["verdict"], "issues_found")
        self.assertIn("RCE-001", {f["rule_id"] for f in data["findings"]})

    def test_missing_path_returns_error_not_exception(self):
        data = mcp_server.audit_skill("/nonexistent/path/that/does/not/exist")
        self.assertIn("error", data)
        self.assertIn("does not exist", data["error"])

    def test_file_path_returns_error(self):
        data = mcp_server.audit_skill(str(SAMPLES / "clean-skill" / "SKILL.md"))
        self.assertIn("error", data)
        self.assertIn("not a directory", data["error"])

    def test_url_returns_error(self):
        data = mcp_server.audit_skill("https://github.com/someone/some-skill")
        self.assertIn("error", data)

    def test_empty_path_returns_error(self):
        self.assertIn("error", mcp_server.audit_skill(""))


class AuditSummaryToolTests(unittest.TestCase):
    def test_cookie_sample_summary_counts(self):
        data = mcp_server.audit_summary(str(SAMPLES / "cookie-reader-skill"))
        self.assertEqual(data["verdict"], "issues_found")
        self.assertGreaterEqual(data["counts"]["high"], 1)
        self.assertEqual(
            data["counts"]["total"],
            data["counts"]["high"] + data["counts"]["medium"] + data["counts"]["low"],
        )
        self.assertIsInstance(data["summary"], str)
        self.assertIn("issues found", data["summary"])

    def test_clean_sample_summary(self):
        data = mcp_server.audit_summary(str(SAMPLES / "clean-skill"))
        self.assertEqual(data["verdict"], "verified_ok")
        self.assertEqual(data["counts"]["total"], 0)

    def test_summary_missing_path_returns_error(self):
        self.assertIn("error", mcp_server.audit_summary("/no/such/dir"))


class GrokFixMcpTests(unittest.TestCase):
    """MCP-side fixes from the Grok Bot formal review (item 11) and the
    PC Claude review's five minor blemishes."""

    def test_url_error_names_the_tool_and_covers_ftp_case_insensitively(self):
        data = mcp_server.audit_summary("https://github.com/someone/some-skill")
        self.assertIn("error", data)
        self.assertIn("audit_summary", data["error"])
        data2 = mcp_server.audit_skill("FTP://EXAMPLE.COM/some-skill")
        self.assertIn("error", data2)
        self.assertIn("audit_skill", data2["error"])

    def test_findings_marked_untrusted_with_notice(self):
        data = mcp_server.audit_skill(str(SAMPLES / "remote-exec-skill"))
        self.assertIn("evidence_notice", data)
        self.assertTrue(data["findings"])
        self.assertTrue(all(f.get("untrusted_data") is True for f in data["findings"]))

    def test_summary_counts_include_info(self):
        data = mcp_server.audit_summary(str(SAMPLES / "defensive-skill"))
        self.assertEqual(data["verdict"], "verified_ok")
        self.assertGreaterEqual(data["counts"]["info"], 1)
        self.assertEqual(
            data["counts"]["total"],
            data["counts"]["high"] + data["counts"]["medium"]
            + data["counts"]["low"] + data["counts"]["info"],
        )
        self.assertIn("blind_spots", data)

    def test_summary_unverifiable_carries_blind_spots(self):
        import tempfile

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "SKILL.md").write_text("# x\n", encoding="utf-8")
        (root / "payload.so").write_bytes(b"\x7fELF\x00")
        data = mcp_server.audit_summary(str(root))
        self.assertEqual(data["verdict"], "unverifiable")
        self.assertTrue(any("payload.so" in s for s in data["blind_spots"]))

    def test_summary_reports_commit_sha_in_git_repo(self):
        data = mcp_server.audit_summary(str(ROOT))
        sha = data.get("commit_sha")
        self.assertIsNotNone(sha)
        self.assertEqual(len(sha), 40)
        int(sha, 16)  # must be hex

    # -- Re-review minor 6: wider escaping + blind-spot marking -------------
    def test_escape_controls_covers_c1_bidi_separators_and_tags(self):
        raw = "a\x85b\u2028c\u2029d\u202ee\U000e0041f\x7fg"
        out = mcp_server._escape_controls(raw)
        for escaped in (
            "\\u0085", "\\u2028", "\\u2029", "\\u202e", "\\ue0041", "\\u007f",
        ):
            self.assertIn(escaped, out)
        for ch in ("\x85", "\u2028", "\u2029", "\u202e", "\U000e0041", "\x7f"):
            self.assertNotIn(ch, out)

    def _blind_spot_skill(self) -> Path:
        import tempfile

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "SKILL.md").write_text("# x\n", encoding="utf-8")
        (root / "payload.so").write_bytes(b"\x7fELF\x00")
        return root

    def test_summary_blind_spots_marked_untrusted(self):
        data = mcp_server.audit_summary(str(self._blind_spot_skill()))
        self.assertTrue(data["blind_spots"])
        self.assertTrue(all("untrusted" in s for s in data["blind_spots"]))
        self.assertTrue(any("payload.so" in s for s in data["blind_spots"]))

    def test_audit_skill_blind_spots_marked_untrusted(self):
        data = mcp_server.audit_skill(str(self._blind_spot_skill()))
        self.assertTrue(data["blind_spots"])
        self.assertTrue(all("untrusted" in s for s in data["blind_spots"]))


@unittest.skipIf(HAS_MCP, "only relevant when the mcp dependency is absent")
class MissingDependencyTests(unittest.TestCase):
    def test_main_prints_one_friendly_line_not_a_traceback(self):
        import contextlib
        import io

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                mcp_server.main()
        self.assertEqual(cm.exception.code, 1)
        out = err.getvalue()
        self.assertIn("pip install", out)
        self.assertNotIn("Traceback", out)


@unittest.skipUnless(HAS_MCP, "optional mcp dependency not installed")
class McpProtocolSmokeTest(unittest.TestCase):
    def test_initialize_list_tools_and_call(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async def run():
            params = StdioServerParameters(
                command=sys.executable,
                args=["-m", "skill_auditor.mcp_server"],
                cwd=str(ROOT),
                env={**os.environ, "PYTHONPATH": str(ROOT)},
            )
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await asyncio.wait_for(session.initialize(), timeout=30)
                    tools = await asyncio.wait_for(session.list_tools(), timeout=30)
                    names = [t.name for t in tools.tools]
                    result = await asyncio.wait_for(
                        session.call_tool(
                            "audit_summary", {"path": str(SAMPLES / "clean-skill")}
                        ),
                        timeout=30,
                    )
                    error_result = await asyncio.wait_for(
                        session.call_tool(
                            "audit_summary", {"path": "/no/such/dir"}
                        ),
                        timeout=30,
                    )
                    return names, result, error_result

        names, result, error_result = asyncio.run(run())
        self.assertEqual(sorted(names), ["audit_skill", "audit_summary"])
        self.assertFalse(result.isError)
        self.assertIn("verified_ok", result.content[0].text)
        # structuredContent must be populated (PC review blemish #3).
        self.assertIsNotNone(result.structuredContent)
        self.assertEqual(result.structuredContent["verdict"], "verified_ok")
        # Validation errors must surface as isError=True (blemish #2).
        self.assertTrue(error_result.isError)


if __name__ == "__main__":
    unittest.main()
