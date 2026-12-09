"""Shared switches for tests that need the compiled checker or the MCP SDK.

Locally these tests are skipped when the dependency is missing. With
RULELATCH_REQUIRE_INTEGRATION=1 (set in CI) a missing dependency is an error,
so security-relevant integration tests can never be skipped silently.
"""

import importlib.util
import os
from pathlib import Path
import unittest

BINARY = os.environ.get("RULELATCH_TEST_BINARY")
REQUIRED = os.environ.get("RULELATCH_REQUIRE_INTEGRATION") == "1"
HAS_MCP = importlib.util.find_spec("mcp") is not None

if REQUIRED and not (BINARY and Path(BINARY).is_file()):
    raise RuntimeError(
        "RULELATCH_REQUIRE_INTEGRATION=1 requires RULELATCH_TEST_BINARY to name the compiled checker"
    )
if REQUIRED and not HAS_MCP:
    raise RuntimeError("RULELATCH_REQUIRE_INTEGRATION=1 requires the optional MCP SDK")

needs_binary = unittest.skipUnless(
    BINARY, "Set RULELATCH_TEST_BINARY to the compiled rulelatch-checker"
)
needs_mcp = unittest.skipUnless(HAS_MCP, "Install the optional MCP v1 SDK")
