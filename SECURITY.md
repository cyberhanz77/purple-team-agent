# Security Policy

## Scope & Authorized Use
This framework is built strictly for **local-first, authorized lab testing** (such as local Docker instances of OWASP Juice Shop and Wazuh SIEM).

* **Target Allowlist (`shared/guardrails.py`):** Active HTTP and Nuclei scans are deterministically restricted to `127.0.0.1`, `localhost`, and local Docker subnets (`127.0.0.0/8`, `172.16.0.0/12`), raising `PermissionError` for external domains.
* **Path Isolation (`shared/guardrails.py`):** SAST scans are restricted to the local `./targets` directory to prevent path traversal.
* **Audit Logging:** Tool invocations are recorded in an append-only `audit_trail.jsonl` file.
* **Human-in-the-Loop Gate:** Drafted Sigma rules and Python code patches are written to `review_queue/` and are never auto-deployed to production systems.
* **Lab Credentials:** Default Wazuh credentials in `.env.example` (`admin` / `SecretPassword`) are strictly for isolated local Docker containers bound to `127.0.0.1`. Do not reuse them on networked hosts.

## Reporting a Vulnerability
If you discover a guardrail bypass, prompt-injection escape, or dependency vulnerability in this repository:
1. Do **not** open a public GitHub Issue with exploit details.
2. Report it privately via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**).
3. Include reproduction steps and the relevant `audit_trail.jsonl` entry (with any sensitive local paths redacted).
