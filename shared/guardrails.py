from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

AUDIT_LOG = Path("audit_trail.jsonl")

# Hard allowlist for Track B (Offensive / AppSec)
ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
ALLOWED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),  # Docker lab subnets
]
ALLOWED_REPO_ROOT = Path("./targets").resolve()


def log_tool_event(agent_track: str, tool: str, params: dict, status: str) -> None:
    """Append-only JSONL audit record for every MCP tool invocation."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "track": agent_track,
        "tool": tool,
        "params": params,
        "status": status,
    }
    with AUDIT_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def assert_allowed_target_url(url: str) -> str:
    """Block any scan or probe outside localhost / Docker lab networks."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid target URL: {url}")

    host = parsed.hostname.lower()
    if host in ALLOWED_HOSTS:
        return url

    try:
        ip = ipaddress.ip_address(host)
        if any(ip in net for net in ALLOWED_NETWORKS):
            return url
    except ValueError:
        pass

    raise PermissionError(f"Blocked out-of-scope target: {host}")


def assert_allowed_repo_path(repo_path: str) -> Path:
    """Ensure SAST scans stay strictly inside ./targets."""
    resolved = Path(repo_path).resolve()
    if not resolved.is_relative_to(ALLOWED_REPO_ROOT):
        raise PermissionError(f"Blocked path outside {ALLOWED_REPO_ROOT}: {resolved}")
    return resolved
