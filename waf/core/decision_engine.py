from waf.core.detectors.engine import summarize_all_findings


def analyze_combined(
    fingerprint: dict,
    behavior: dict,
    param_results: list,
    global_analysis: dict,
):
    findings = []
    findings.extend(fingerprint.get("findings", []))
    findings.extend(behavior.get("findings", []))
    findings.extend(global_analysis.get("findings", []))

    for item in param_results:
        findings.append(
            {
                "detector_name": "param_payload",
                "category": "payload",
                "severity": "medium" if item.get("action") == "SUSPICIOUS" else "high",
                "confidence": 0.7,
                "matched_evidence": item.get("matches", []),
                "explanation": f"Parameter {ithttp://localhost:11434em.get('param')} matched payload rules.",
                "recommended_action": item.get("action", "SUSPICIOUS"),
                "score": item.get("score", 0),
                "metadata": {"param": item.get("param")},
            }
        )

    summary = summarize_all_findings(findings, {})
    return {
        "score": summary["score"],
        "reasons": [reason["explanation"] for reason in summary["reasons"]],
        "action": summary["action"],
        "findings": findings,
    }
