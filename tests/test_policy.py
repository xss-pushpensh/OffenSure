import pytest
from offensure.gate.policy import load_policy, evaluate

def test_policy_limits_are_validated(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text("max_crashes: 0\n")
    with pytest.raises(ValueError):
        load_policy(str(path))

def test_policy_gate():
    result = evaluate([{"score": {"tier": "P1"}}], {"fail_on_tiers": ["P0", "P1"]})
    assert result["pass"] is False
