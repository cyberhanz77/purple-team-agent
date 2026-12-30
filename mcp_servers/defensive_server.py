from __future__ import annotations

import os

import httpx
from fastmcp import FastMCP

from shared.guardrails import assert_allowed_target_url, log_tool_event

mcp = FastMCP("defensive-soc-tools")

WAZUH_INDEXER_URL = os.getenv("WAZUH_INDEXER_URL", "https://127.0.0.1:9200").rstrip("/")
WAZUH_INDEXER_USER = os.getenv("WAZUH_INDEXER_USER", "admin")
WAZUH_INDEXER_PASS = os.getenv("WAZUH_INDEXER_PASS", "SecretPassword")
WAZUH_VERIFY_TLS = os.getenv("WAZUH_VERIFY_TLS", "0") == "1"

# Map human severity labels to Wazuh rule.level thresholds (0-15 scale)
SEVERITY_TO_MIN_LEVEL = {
    "low": 3,
    "medium": 7,
    "high": 10,
    "critical": 12,
}

# Local IOC watchlist for offline testing (expand with VirusTotal/AbuseIPDB later)
LOCAL_THREAT_INTEL = {
    "198.51.100.23": {"reputation": "malicious", "category": "known_sqli_scanner", "confidence": 92},
    "127.0.0.1": {"reputation": "internal", "category": "local_lab", "confidence": 100},
}


def _indexer_client() -> httpx.Client:
    assert_allowed_target_url(WAZUH_INDEXER_URL)
    return httpx.Client(
        auth=(WAZUH_INDEXER_USER, WAZUH_INDEXER_PASS),
        verify=WAZUH_VERIFY_TLS,
        timeout=15.0,
    )


@mcp.tool
def get_siem_health() -> dict:
    """Check Wazuh Indexer cluster health and total indexed alert count."""
    log_tool_event("defensive", "get_siem_health", {"url": WAZUH_INDEXER_URL}, "ok")
    with _indexer_client() as client:
        health = client.get(f"{WAZUH_INDEXER_URL}/_cluster/health").json()
        count_resp = client.get(f"{WAZUH_INDEXER_URL}/wazuh-alerts-*/_count")
        total_alerts = count_resp.json().get("count", 0) if count_resp.status_code == 200 else 0
    return {
        "cluster_status": health.get("status", "unknown"),
        "number_of_nodes": health.get("number_of_nodes", 0),
        "total_indexed_alerts": total_alerts,
    }


@mcp.tool
def query_siem_alerts(severity: str = "high", limit: int = 10) -> list[dict]:
    """Fetch recent live alerts from Wazuh Indexer filtered by minimum severity (low, medium, high, critical)."""
    min_level = SEVERITY_TO_MIN_LEVEL.get(severity.lower(), 3)
    capped_limit = max(1, min(limit, 20))
    log_tool_event(
        "defensive",
        "query_siem_alerts",
        {"severity": severity, "min_level": min_level, "limit": capped_limit},
        "ok",
    )

    query_body = {
        "size": capped_limit,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"range": {"rule.level": {"gte": min_level}}},
    }

    with _indexer_client() as client:
        resp = client.post(f"{WAZUH_INDEXER_URL}/wazuh-alerts-*/_search", json=query_body)
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        hits = resp.json().get("hits", {}).get("hits", [])

    # Return compact fields so raw JSON logs do not overflow the local LLM context window
    results = []
    for hit in hits:
        src = hit.get("_source", {})
        rule = src.get("rule", {})
        data = src.get("data", {})
        results.append(
            {
                "alert_id": hit.get("_id", ""),
                "timestamp": src.get("timestamp", ""),
                "rule_id": rule.get("id", ""),
                "rule_level": rule.get("level", 0),
                "rule": rule.get("description", ""),
                "mitre_ids": rule.get("mitre", {}).get("id", []),
                "agent": src.get("agent", {}).get("name", "unknown"),
                "src_ip": data.get("srcip") or data.get("src_ip") or "none",
                "full_log": str(src.get("full_log", ""))[:400],
            }
        )
    return results


@mcp.tool
def enrich_ip(ip_address: str) -> dict:
    """Look up threat intelligence reputation for a single IPv4/IPv6 address."""
    log_tool_event("defensive", "enrich_ip", {"ip_address": ip_address}, "ok")
    intel = LOCAL_THREAT_INTEL.get(
        ip_address,
        {"reputation": "unknown", "category": "unclassified", "confidence": 0},
    )
    return {"ip": ip_address, **intel}


if __name__ == "__main__":
    mcp.run()
