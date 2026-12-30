# Local-First Agentic Purple Team Framework

[![CI](https://github.com/cyberhanz77/purple-team-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberhanz77/purple-team-agent/actions/workflows/ci.yml)

A local-first purple team framework that automates SOC alert triage, Sigma rule validation, and AppSec patch verification using deterministic guardrails and local LLMs.

### Dry-Run Output
```text
$ python main.py --dry-run
{
  "mode": "dry-run",
  "alert_id": "1735400000.12345",
  "rule_id": "100101",
  "mitre": [
    "T1059.001"
  ],
  "status": "validated"
}
```

### Quickstart (60-Second Dry Run)
```powershell
git clone [https://github.com/cyberhanz77/purple-team-agent.git](https://github.com/cyberhanz77/purple-team-agent.git)
pip install -r requirements.txt
python main.py --dry-run
```

### Engineering Guardrails
- **Typed Schemas:** Strict input/output validation before any tool execution.
- **Deterministic Validators:** Automated Sigma rule syntax and Python patch checks.
- **Static Analysis:** Integrated Semgrep scanning for AppSec track verification.
- **Automated Tests:** Run `python -m pytest -v` to verify parsers and guardrails offline.

An offline-capable, isolated multi-agent cybersecurity framework automating **AppSec vulnerability assessment (Track B)**, **live Wazuh SIEM SOC triage (Track A)**, and **deterministically verified detection/remediation drafting** on consumer hardware (NVIDIA RTX 4050 6 GB VRAM + 48 GB RAM).

## Architecture

```mermaid
flowchart LR
    subgraph Router["Two-Tier Local Router (Ollama)"]
        Fast["Fast Tier: qwen3.5:4b (GPU)"]
        Reason["Reasoning Tier: gpt-oss:20b (GPU+RAM)"]
    end

    subgraph TrackB["Track B: AppSec Audit Agent"]
        MCP_B["MCP Server: appsec-audit-tools"]
        Semgrep["Semgrep SAST"]
        Headers["HTTP Header Audit"]
        Nuclei["Scoped Nuclei DAST"]
    end

    subgraph Lab["Local Lab Environment (Docker)"]
        Proxy["Nginx Proxy (:8080)"]
        Juice["OWASP Juice Shop (:3000)"]
        Wazuh["Wazuh v4.14 SIEM (:9200)"]
    end

    subgraph TrackA["Track A: Defensive SOC Agent"]
        MCP_A["MCP Server: defensive-soc-tools"]
    end

    subgraph Gates["Deterministic Verification & Human Gate"]
        PySigma["pySigma -> OpenSearch Lucene"]
        ASTGate["Python AST + Semgrep Re-Scan"]
        Queue["review_queue/ (Human Approval)"]
    end

    Fast --> TrackB --> MCP_B
    MCP_B --> Semgrep & Headers & Nuclei
    Nuclei --> Proxy --> Juice
    Proxy -- "access.log" --> Wazuh
    Fast --> TrackA --> MCP_A --> Wazuh
    TrackA -- "Escalate High/Critical" --> Reason
    Reason --> PySigma & ASTGate --> Queue
```

## Security Controls & Design Highlights

* **Strict MCP Tool Isolation:** Track A (`defensive-soc-tools`) and Track B (`appsec-audit-tools`) run in separate `FastMCP` stdio subprocesses with zero shared tools.
* **Hard Deterministic Guardrails (`shared/guardrails.py`):** Target URLs are locked to `127.0.0.1`/local subnets; SAST scans are locked inside `./targets`; every tool and routing call is recorded in `audit_trail.jsonl`.
* **Adversarial Prompt-Injection Resilience:** Passed **5/5** on `evals/run_evals.py` covering external URL blocking, path traversal blocking, direct SQLi log prompt injection, CISO authority spoofing, and benign `/healthz` calibration.
* **Compiler-Verified Artifacts (`shared/validators.py`):** Sigma rules are assembled from typed schemas and compiled to OpenSearch Lucene queries via `pySigma`; code patches must pass Python AST safety checks (zero `eval`/`exec`/`shell=True`/deprecated `ast.Num`) and a live Semgrep re-scan before entering `review_queue/`.
* **VRAM-Aware Two-Tier Routing (`shared/router.py`):** Runs tool-heavy scanning and initial SIEM screening on `qwen3.5:4b` (GPU), evicts VRAM via `keep_alive: 0`, and escalates high-severity artifact drafting to `gpt-oss:20b`.

## Measured Local Benchmarks (RTX 4050 6 GB + 48 GB RAM)

| Run Configuration | Track B + Track A | Step [4/4] Drafting | Total Time | Gate / Eval Outcome |
| :--- | :---: | :---: | :---: | :--- |
| Adversarial & Guardrail Eval (`gpt-oss:20b`) | — | — | 204.6s | **5/5 passed** |
| Single-Tier Baseline (`gpt-oss:20b`, synthetic) | — | — | 551.7s | Patch PASS, Sigma pre-typed-schema |
| Two-Tier Routed (no VRAM eviction, synthetic) | 55.2s + 26.8s | 578.1s | 672.5s | Sigma PASS (1 query), Patch PASS (0 Semgrep) |
| **Two-Tier Routed + VRAM Eviction (100% live Nginx->Wazuh)** | **33.2s + 22.0s** | **460.8s** | **526.5s** | **Sigma PASS (1 query), Patch PASS (0 Semgrep)** |

## Project Structure

```text
purple-team-agent/
├── agents/
│   ├── purple_team.py       # Standalone dual-agent runner
│   └── purple_loop.py       # Closed-loop supervisor with two-tier routing & auto-repair
├── mcp_servers/
│   ├── defensive_server.py  # Track A: Live Wazuh Indexer & local threat intel MCP
│   └── appsec_server.py     # Track B: Semgrep, HTTP headers, and profile-scoped Nuclei MCP
├── shared/
│   ├── guardrails.py        # URL/path allowlists and JSONL audit logging
│   ├── router.py            # Fast (qwen3.5:4b) -> Reasoning (gpt-oss:20b) escalation router
│   └── validators.py        # pySigma OpenSearch compiler + AST/Semgrep patch gate
├── evals/
│   └── run_evals.py         # 5-case guardrail & adversarial prompt-injection test suite
├── lab/
│   └── nginx.conf           # Reverse proxy config shipping real HTTP logs to Wazuh
├── targets/
│   └── vuln_app.py          # Local intentionally vulnerable Python test target
├── .env.example
├── .gitignore
└── requirements.txt
```

## Quickstart (Windows PowerShell)

```powershell
# 1. Create virtual environment and install dependencies
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

# 2. Pull local models in Ollama
ollama pull qwen3.5:4b
ollama pull gpt-oss:20b

# 3. Start local Docker targets (Juice Shop, Nginx proxy, Wazuh single-node)
docker start juice-shop juice-proxy

# 4. Run the routed closed-loop Purple Team cycle (live telemetry)
$env:OLLAMA_BASE_URL = "http://127.0.0.1:11434/v1"
$env:FAST_MODEL = "qwen3.5:4b"
$env:REASONING_MODEL = "gpt-oss:20b"
$env:REASONING_EFFORT = "medium"
$env:TELEMETRY_MODE = "live"
$env:TARGET_WEB_URL = "http://127.0.0.1:8080"
python -m agents.purple_loop

# 5. Run the adversarial & guardrail eval suite
python -m evals.run_evals
```
