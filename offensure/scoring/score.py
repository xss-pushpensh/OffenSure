"""Evidence-based exploitability scoring; unknown reachability is not treated as false."""
EXPOSURE_WEIGHT = {"internet": 1.0, "internal": 0.7, "localhost": 0.3, "unknown": 0.5}

def compute_score(crash: dict, reach: dict, exposure: str = "unknown") -> dict:
    cvss = float(crash.get("cvss", 0.0) or 0.0)
    static_reach = reach.get("static")
    runtime_reach = reach.get("runtime")
    exp_weight = EXPOSURE_WEIGHT.get(exposure, EXPOSURE_WEIGHT["unknown"])
    base = cvss * 10
    if static_reach is True:
        base += 10
    if runtime_reach is True:
        base += 20
    elif runtime_reach is False:
        base -= 15
    # None means unavailable/not measured: do not penalize as a negative result.
    score = max(0.0, min(100.0, base * exp_weight))
    tier = "P0" if score >= 80 else "P1" if score >= 60 else "P2" if score >= 35 else "P3"
    return {"score": round(score, 2), "tier": tier, "cvss": cvss,
            "static_reachable": static_reach, "runtime_reachable": runtime_reach,
            "runtime_status": reach.get("runtime_status", "not_run"),
            "static_status": reach.get("static_status", "not_run"),
            "exposure": exposure, "cwe": crash.get("cwe"), "type": crash.get("type")}

def score_all(triage_results: list, reach_map: dict, exposure: str = "unknown") -> list:
    findings = []
    for index, crash in enumerate(triage_results):
        reach = reach_map.get(crash.get("crash_file"), reach_map.get(crash.get("cwe"), {}))
        findings.append({"crash": crash, "score": compute_score(crash, reach, exposure)})
    return findings
