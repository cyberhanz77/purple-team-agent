from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

import yaml
from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.collection import SigmaCollection

ALLOWED_LOGSOURCE_KEYS = {"category", "product", "service", "definition"}
ATTACK_TACTICS = {
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
}


def normalize_sigma_yaml(yaml_text: str) -> str:
    """Deterministically repair common LLM Sigma formatting issues before pySigma compilation."""
    parsed = yaml.safe_load(yaml_text)
    if not isinstance(parsed, dict):
        return yaml_text

    # Unwrap if the LLM nested the rule under a single key like `sigma:` or `rule:`
    if len(parsed) == 1:
        only_val = next(iter(parsed.values()))
        if isinstance(only_val, dict) and ("title" in only_val or "detection" in only_val):
            parsed = only_val

    # Ensure valid UUID for `id`
    try:
        uuid.UUID(str(parsed.get("id", "")))
    except (ValueError, TypeError):
        parsed["id"] = str(uuid.uuid4())

    # Strip non-standard keys from `logsource`
    logsource = parsed.get("logsource")
    if isinstance(logsource, dict):
        parsed["logsource"] = {k: v for k, v in logsource.items() if k in ALLOWED_LOGSOURCE_KEYS}

    # Ensure every tag uses `namespace.name` format
    tags = parsed.get("tags")
    if isinstance(tags, list):
        fixed_tags = []
        for raw in tags:
            tag = str(raw).strip().lower().replace(" ", "-")
            if not tag:
                continue
            if "." not in tag:
                if re.fullmatch(r"t\d{4}(\.\d{3})?", tag) or tag in ATTACK_TACTICS:
                    tag = f"attack.{tag}"
                else:
                    tag = f"custom.{tag}"
            fixed_tags.append(tag)
        parsed["tags"] = fixed_tags

    return yaml.safe_dump(parsed, sort_keys=False)


def validate_sigma_yaml(yaml_text: str) -> dict:
    """Validate Sigma YAML structure and compile it to an OpenSearch Lucene query."""
    errors: list[str] = []
    queries: list[str] = []
    normalized_yaml = yaml_text

    try:
        normalized_yaml = normalize_sigma_yaml(yaml_text)
        parsed = yaml.safe_load(normalized_yaml)
        if not isinstance(parsed, dict):
            return {
                "valid": False,
                "errors": ["YAML root is not a mapping."],
                "opensearch_queries": [],
                "normalized_yaml": yaml_text,
            }

        logsource = parsed.get("logsource")
        if not isinstance(logsource, dict) or not logsource:
            errors.append("Missing or invalid logsource block.")

        collection = SigmaCollection.from_yaml(normalized_yaml)
        backend = OpensearchLuceneBackend()
        queries = backend.convert(collection)
        if not queries:
            errors.append("pySigma produced no OpenSearch Lucene queries.")
    except Exception as exc:  # noqa: BLE001 - return structured validation errors
        errors.append(f"pySigma validation/conversion failed: {exc}")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "opensearch_queries": queries,
        "normalized_yaml": normalized_yaml,
    }


def validate_python_patch(code: str) -> dict:
    """Validate drafted Python code with AST safety rules and a live Semgrep re-scan."""
    errors: list[str] = []

    if r"\u003c" in code or r"\u003e" in code:
        errors.append("Contains JSON-escaped angle brackets (\\u003c or \\u003e).")

    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return {"valid": False, "errors": [f"Python SyntaxError: {exc}"], "semgrep_findings": 0}

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                errors.append(f"Forbidden dynamic execution call: {node.func.id}() on line {node.lineno}.")
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    errors.append(f"Forbidden shell=True argument on line {node.lineno}.")
        if isinstance(node, ast.Attribute) and node.attr == "Num":
            errors.append(f"Deprecated ast.Num reference on line {node.lineno}; use ast.Constant.")

    semgrep_count = 0
    semgrep_bin = shutil.which("semgrep")
    if semgrep_bin:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_file = Path(tmpdir) / "patched_candidate.py"
            tmp_file.write_text(code, encoding="utf-8")
            proc = subprocess.run(
                [semgrep_bin, "--config", "p/owasp-top-ten", "--json", "--quiet", str(tmp_file)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=90,
                check=False,
            )
            if proc.returncode in (0, 1) and proc.stdout.strip().startswith("{"):
                findings = json.loads(proc.stdout).get("results", [])
                semgrep_count = len(findings)
                if semgrep_count > 0:
                    errors.append(f"Semgrep still reported {semgrep_count} finding(s) in patched code.")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "semgrep_findings": semgrep_count,
    }
