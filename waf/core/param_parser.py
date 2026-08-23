import json
import urllib.parse


def _flatten_json(value):
    if isinstance(value, dict):
        flattened = {}
        for key, item in value.items():
            if isinstance(item, list):
                flattened[key] = [str(entry) for entry in item]
            elif isinstance(item, dict):
                flattened[key] = [json.dumps(item, ensure_ascii=False)]
            elif item is not None:
                flattened[key] = [str(item)]
        return flattened

    return {}


def extract_params(parsed_request):
    params = {}

    query = parsed_request.get("query", "")
    query_params = urllib.parse.parse_qs(query, keep_blank_values=True)
    for key, values in query_params.items():
        params[key] = values

    headers = {str(k).lower(): str(v) for k, v in parsed_request.get("headers", {}).items()}
    body = parsed_request.get("body", b"").decode(errors="ignore")
    content_type = headers.get("content-type", "").lower()

    if "application/x-www-form-urlencoded" in content_type or (
        "=" in body and "multipart/form-data" not in content_type
    ):
        body_params = urllib.parse.parse_qs(body, keep_blank_values=True)
        for key, values in body_params.items():
            params.setdefault(key, []).extend(values)

    if "application/json" in content_type and body.strip():
        try:
            json_body = json.loads(body)
        except json.JSONDecodeError:
            json_body = None

        if isinstance(json_body, dict):
            for key, values in _flatten_json(json_body).items():
                params.setdefault(key, []).extend(values)

    return params
