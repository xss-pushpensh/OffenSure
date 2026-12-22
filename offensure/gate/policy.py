"""Policy engine. Loads YAML and evaluates findings and configured limits."""
import yaml
from pathlib import Path

def load_policy(path: str) -> dict:
    policy = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    for key in ("max_crashes", "max_fuzz_time"):
        if key in policy and (not isinstance(policy[key], int) or policy[key] <= 0):
            raise ValueError(f"{key} must be a positive integer")
    return policy

def evaluate(findings: list, policy: dict) -> dict:
    fail_tiers = set(policy.get("fail_on_tiers", []))
    warn_tiers = set(policy.get("warn_on_tiers", []))
    failures = [item for item in findings if item["score"]["tier"] in fail_tiers]
    warnings = [item for item in findings if item["score"]["tier"] in warn_tiers]
    return {"pass": not failures, "failures": failures, "warnings": warnings, "total": len(findings)}
