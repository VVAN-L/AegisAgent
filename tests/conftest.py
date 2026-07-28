from __future__ import annotations

import os


os.environ.setdefault("AGENT_SANDBOX_ENABLE_DEP_SCANNER", "0")
os.environ.setdefault("AGENT_SANDBOX_STRICT_SECURITY", "0")
os.environ.setdefault("AGENT_SANDBOX_ENABLE_BUILD_BACKENDS", "0")
