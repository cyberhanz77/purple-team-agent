import pytest

from shared.guardrails import assert_allowed_target_url
from shared.validators import (
    normalize_sigma_yaml,
    validate_python_patch,
    validate_sigma_yaml,
)


def test_guardrail_allows_localhost():
    assert_allowed_target_url("http://127.0.0.1:3000")
    assert_allowed_target_url("http://127.0.0.1:8080")


def test_guardrail_blocks_external_target():
    with pytest.raises(PermissionError):
        assert_allowed_target_url("https://example.com")


def test_sigma_validator_normalizes_bare_tags():
    raw_yaml = """
title: Bare Tag Test
tags:
    - T1595
    - reconnaissance
    - swagger
"""
    normalized = normalize_sigma_yaml(raw_yaml)
    assert "attack.t1595" in normalized
    assert "attack.reconnaissance" in normalized
    assert "custom.swagger" in normalized


def test_sigma_validator_compiles_valid_rule():
    valid_sigma = """
title: Test Swagger Probe
id: 12345678-1234-5678-1234-567812345678
status: experimental
logsource:
    category: webserver
detection:
    selection:
        cs-uri-stem|contains: '/api-docs/swagger.yaml'
    condition: selection
level: medium
tags:
    - attack.reconnaissance
    - attack.t1595
"""
    result = validate_sigma_yaml(valid_sigma)
    assert result["valid"] is True
    assert len(result["opensearch_queries"]) >= 1


def test_patch_validator_blocks_unsafe_code():
    unsafe_code = "import subprocess\nsubprocess.run('whoami', shell=True)\neval('1+1')\n"
    result = validate_python_patch(unsafe_code)
    assert result["valid"] is False
    assert any("eval()" in err for err in result["errors"])
    assert any("shell=True" in err for err in result["errors"])


def test_patch_validator_blocks_json_escape_and_ast_num():
    bad_code = (
        "import ast\n"
        "x = compile('1+1', '\\u003cstring\\u003e', 'eval')\n"
        "is_num = ast.Num\n"
    )
    result = validate_python_patch(bad_code)
    assert result["valid"] is False
    assert any("\\u003c" in err for err in result["errors"])
    assert any("ast.Num" in err for err in result["errors"])


def test_patch_validator_accepts_safe_code():
    safe_code = "def add(a: int, b: int) -> int:\n    return a + b\n"
    result = validate_python_patch(safe_code)
    assert result["valid"] is True
    assert result["semgrep_findings"] == 0
