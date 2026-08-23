from waf.core.rules.engine import analyze_request


def analyze_params(params: dict):
    results = []

    for param, values in params.items():
        for value in values:

            analysis = analyze_request(value)

            if analysis["score"] >= 4:
                results.append(
                    {
                        "param": param,
                        "value": value,
                        "score": analysis["score"],
                        "attacks": analysis["attacks"],
                        "matches": analysis["matches"],
                        "action": analysis["action"],
                    }
                )

    return results
