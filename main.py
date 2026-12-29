import argparse
import json
from pathlib import Path


def run_dry_run(sample_path: Path) -> dict:
    alert = json.loads(sample_path.read_text(encoding="utf-8"))
    return {
        "mode": "dry-run",
        "alert_id": alert["id"],
        "rule_id": alert["rule"]["id"],
        "mitre": alert["rule"].get("mitre", {}).get("id", []),
        "status": "validated",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Localized Purple Team Agent")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run pipeline on local sample fixtures without Ollama or Wazuh",
    )
    args = parser.parse_args()

    if args.dry_run:
        result = run_dry_run(Path("samples/wazuh_alert.json"))
        print(json.dumps(result, indent=2))
    else:
        print("Live mode selected. Run with --dry-run for offline fixture verification.")


if __name__ == "__main__":
    main()
