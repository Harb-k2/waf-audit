from __future__ import annotations

import json
import urllib.parse
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
ACTION_ORDER = {"ALLOW": 0, "SUSPICIOUS": 1, "BLOCK": 2}


@dataclass(slots=True)
class RequestContext:
    method: str
    path: str
    query: str
    headers: dict[str, str]
    body: bytes
    body_text: str
    client_ip: str
    content_type: str
    query_params: dict[str, list[str]]
    form_params: dict[str, list[str]]
    json_data: Any
    params: dict[str, list[str]]

    def combined_text(self, include_headers: bool = False) -> str:
        parts = [self.path, self.query, self.body_text]
        if include_headers:
            parts.append(" ".join(f"{k}: {v}" for k, v in self.headers.items()))
        return " ".join(part for part in parts if part)

    def first_header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


def flatten_json_values(value: Any) -> list[str]:
    values: list[str] = []

    if isinstance(value, dict):
        for item in value.values():
            values.extend(flatten_json_values(item))
    elif isinstance(value, list):
        for item in value:
            values.extend(flatten_json_values(item))
    elif value is not None:
        values.append(str(value))

    return values


def merge_params(*sources: dict[str, list[str]]) -> dict[str, list[str]]:
    merged: dict[str, list[str]] = {}
    for source in sources:
        for key, values in source.items():
            merged.setdefault(key, []).extend(values)
    return merged


def build_context_from_parsed_request(
    parsed_request: dict[str, Any], client_ip: str
) -> RequestContext:
    headers = {str(k).lower(): str(v) for k, v in parsed_request.get("headers", {}).items()}
    body = parsed_request.get("body", b"") or b""
    body_text = body.decode(errors="ignore")
    content_type = headers.get("content-type", "").lower()

    query_params = urllib.parse.parse_qs(parsed_request.get("query", ""), keep_blank_values=True)
    form_params: dict[str, list[str]] = {}
    json_data: Any = None

    if "application/json" in content_type and body_text.strip():
        try:
            json_data = json.loads(body_text)
        except json.JSONDecodeError:
            json_data = None

    if (
        "application/x-www-form-urlencoded" in content_type
        or ("=" in body_text and "multipart/form-data" not in content_type)
    ):
        form_params = urllib.parse.parse_qs(body_text, keep_blank_values=True)

    json_params: dict[str, list[str]] = {}
    if json_data is not None:
        json_params = {"json": flatten_json_values(json_data)}

    return RequestContext(
        method=str(parsed_request.get("method", "GET")).upper(),
        path=str(parsed_request.get("path", "")),
        query=str(parsed_request.get("query", "")),
        headers=headers,
        body=body,
        body_text=body_text,
        client_ip=client_ip,
        content_type=content_type,
        query_params=query_params,
        form_params=form_params,
        json_data=json_data,
        params=merge_params(query_params, form_params, json_params),
    )


def make_finding(
    *,
    detector_name: str,
    category: str,
    severity: str,
    confidence: float,
    matched_evidence: list[str],
    explanation: str,
    recommended_action: str,
    score: int,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "detector_name": detector_name,
        "category": category,
        "severity": severity,
        "confidence": round(float(confidence), 2),
        "matched_evidence": matched_evidence,
        "explanation": explanation,
        "recommended_action": recommended_action,
        "score": int(score),
        "metadata": metadata or {},
    }


def max_action(actions: list[str]) -> str:
    if not actions:
        return "ALLOW"
    return max(actions, key=lambda value: ACTION_ORDER.get(value, 0))


def max_severity(severities: list[str]) -> str:
    if not severities:
        return "low"
    return max(severities, key=lambda value: SEVERITY_ORDER.get(value, 0))


class BaseDetector(ABC):
    name = "base"

    @abstractmethod
    def detect(self, context: RequestContext) -> list[dict[str, Any]]:
        raise NotImplementedError
