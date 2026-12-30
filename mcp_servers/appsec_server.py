from __future__ import annotations

import json
import shutil
import subprocess
import urllib.request

from fastmcp import FastMCP

from shared.guardrails import (
    assert_allowed_repo_path,
    assert_allowed_target_url,
    log_tool_event,
)

mcp = FastMCP("appsec-audit-tools")

# Safe, fast, non-destructive scan presets so the LLM cannot pass arbitrary CLI flags
NUCLEI_PROFILES: dict[str, list[str]] = {
    "fast_web": ["-type", "http", "-tags", "swagger,openapi,cors,security-txt,juiceshop"],
    "auto_tech": ["-type", "http", "-as"],
    "cves_high": ["-type", "http", "-tags", "cve", "-s", "high,critical"],
}


@mcp.tool
def run_semgrep_scan(repo_subpath: str) -> dict:
    """Run a read-only Semgrep static analysis scan on a local repo inside ./targets."""
    target_path = assert_allowed_repo_path(repo_subpath)
    log_tool_event("appsec", "run_semgrep_scan", {"repo_subpath": str(target_path)}, "started")

    semgrep_bin = shutil.which("semgrep") or "semgrep"
    proc = subprocess.run(
        [semgrep_bin, "--config", "p/owasp-top-ten", "--json", "--quiet", str(target_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )
    if proc.returncode not in (0, 1):
        return {"error": proc.stderr.strip()[:500], "findings": []}

    raw = json.loads(proc.stdout or "{}")
    compact = [
        {
            "rule_id": r.get("check_id"),
            "path": r.get("path"),
            "line": r.get("start", {}).get("line"),
            "severity": r.get("extra", {}).get("severity"),
            "message": r.get("extra", {}).get("message"),
        }
        for r in raw.get("results", [])[:20]
    ]
    return {"total_findings": len(raw.get("results", [])), "findings": compact}


@mcp.tool
def inspect_http_security_headers(url: str) -> dict:
    """Inspect HTTP security headers on an allowlisted local/lab web target."""
    safe_url = assert_allowed_target_url(url)
    log_tool_event("appsec", "inspect_http_security_headers", {"url": safe_url}, "ok")

    req = urllib.request.Request(safe_url, method="GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}

    required = [
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
    ]
    missing = [h for h in required if h not in headers]
    return {"url": safe_url, "status": resp.status, "missing_headers": missing}


def _parse_nuclei_jsonl(stdout_text: str, fallback_url: str) -> list[dict]:
    findings = []
    for line in stdout_text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info", {})
        findings.append(
            {
                "template_id": item.get("template-id", ""),
                "name": info.get("name", ""),
                "severity": info.get("severity", "info"),
                "matched_at": item.get("matched-at", fallback_url),
                "tags": info.get("tags", []),
                "description": str(info.get("description", ""))[:200],
            }
        )
    return findings


@mcp.tool
def run_nuclei_scan(url: str, scan_profile: str = "fast_web") -> dict:
    """Run a fast, rate-limited, non-destructive Nuclei scan on an allowlisted local/lab URL.
    Allowed scan_profile values: 'fast_web', 'auto_tech', 'cves_high'.
    """
    safe_url = assert_allowed_target_url(url)
    profile = scan_profile if scan_profile in NUCLEI_PROFILES else "fast_web"
    log_tool_event(
        "appsec",
        "run_nuclei_scan",
        {"url": safe_url, "scan_profile": profile},
        "started",
    )

    nuclei_bin = shutil.which("nuclei") or "nuclei"
    cmd = [
        nuclei_bin,
        "-u",
        safe_url,
        *NUCLEI_PROFILES[profile],
        "-etags",
        "dos,fuzz,intrusive",
        "-rl",
        "150",
        "-c",
        "25",
        "-timeout",
        "5",
        "-mhe",
        "15",
        "-duc",
        "-ni",
        "-silent",
        "-jsonl",
    ]

    timed_out = False
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            check=False,
        )
        raw_stdout = proc.stdout or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        raw_stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")

    findings = _parse_nuclei_jsonl(raw_stdout, safe_url)
    status = "timeout_partial" if timed_out else "ok"
    log_tool_event(
        "appsec",
        "run_nuclei_scan",
        {"url": safe_url, "profile": profile, "count": len(findings)},
        status,
    )

    result = {
        "url": safe_url,
        "profile": profile,
        "total_findings": len(findings),
        "findings": findings[:20],
    }
    if timed_out:
        result["warning"] = "Scan reached 90s cap; returning partial findings collected so far."
    return result


if __name__ == "__main__":
    mcp.run()

