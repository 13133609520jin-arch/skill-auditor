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
                    return names, result

        names, result = asyncio.run(run())
        self.assertEqual(sorted(names), ["audit_skill", "audit_summary"])
        self.assertFalse(result.isError)
        self.assertIn("verified_ok", result.content[0].text)


if __name__ == "__main__":
    unittest.main()
