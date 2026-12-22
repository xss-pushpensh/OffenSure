from offensure.scoring.score import compute_score

def test_unknown_runtime_is_not_penalized_as_false():
    unknown = compute_score({"cvss": 5.5}, {"static": None, "runtime": None})
    negative = compute_score({"cvss": 5.5}, {"static": False, "runtime": False})
    assert unknown["score"] > negative["score"]
    assert unknown["runtime_reachable"] is None

def test_reachability_is_not_overwritten_by_cwe_key():
    result = compute_score({"cvss": 5.5}, {"static": True, "runtime": True}, "internal")
    assert result["static_reachable"] is True
    assert result["runtime_reachable"] is True
