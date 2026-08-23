from types import SimpleNamespace

from waf.config import settings
from waf.core.policy_engine import apply_policy, is_enrolled


def _context(ip="198.51.100.10", path="/login"):
    return SimpleNamespace(client_ip=ip, method="POST", path=path)


def _finding(action="BLOCK"):
    return {
        "detector_name": "payload_rules",
        "category": "sqli",
        "score": 9,
        "severity": "high",
        "confidence": 0.95,
        "recommended_action": action,
        "explanation": "high confidence test evidence",
        "matched_evidence": "redacted",
    }


def test_enforce_at_full_rollout_preserves_recommended_action(monkeypatch):
    monkeypatch.setattr(settings, "DETECTOR_POLICY_VERSION", "test-v1")
    monkeypatch.setattr(settings, "DETECTOR_ROLLOUTS", {"payload_rules": 100})

    result = apply_policy(
        [_finding()],
        detector_name="payload_rules",
        context=_context(),
        mode="enforce",
    )[0]

    assert result["enforcement_action"] == "BLOCK"
    assert result["policy_state"] == "enforce"
    assert result["policy_version"] == "test-v1"
    assert result["rollout_enrolled"] is True


def test_monitor_never_changes_recommendation_into_enforcement(monkeypatch):
    monkeypatch.setattr(settings, "DETECTOR_POLICY_VERSION", "test-v1")
    monkeypatch.setattr(settings, "DETECTOR_ROLLOUTS", {"payload_rules": 100})

    result = apply_policy(
        [_finding()],
        detector_name="payload_rules",
        context=_context(),
        mode="monitor",
    )[0]

    assert result["recommended_action"] == "BLOCK"
    assert result["enforcement_action"] == "MONITOR"
    assert result["policy_state"] == "monitor"


def test_zero_rollout_is_deterministically_shadowed(monkeypatch):
    monkeypatch.setattr(settings, "DETECTOR_ROLLOUTS", {"payload_rules": 0})
    context = _context()

    assert is_enrolled(context, "payload_rules") is False
    result = apply_policy(
        [_finding()],
        detector_name="payload_rules",
        context=context,
        mode="enforce",
    )[0]
    assert result["enforcement_action"] == "MONITOR"
    assert result["policy_state"] == "canary_shadow"
    assert result["rollout_enrolled"] is False


def test_canary_enrollment_is_stable_for_same_request(monkeypatch):
    monkeypatch.setattr(settings, "DETECTOR_ROLLOUTS", {"payload_rules": 37})
    context = _context()

    first = is_enrolled(context, "payload_rules")
    second = is_enrolled(context, "payload_rules")
    assert first == second
    assert isinstance(first, bool)
