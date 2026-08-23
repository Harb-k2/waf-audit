from __future__ import annotations

from datetime import datetime, timezone

_component_state = {
    "redis": {
        "available": True,
        "degraded": False,
        "last_error": None,
        "last_checked_at": None,
    }
}


def mark_component_healthy(component: str):
    state = _component_state.setdefault(component, {})
    state["available"] = True
    state["degraded"] = False
    state["last_error"] = None
    state["last_checked_at"] = datetime.now(timezone.utc).isoformat()


def mark_component_degraded(component: str, error: Exception | str):
    state = _component_state.setdefault(component, {})
    state["available"] = False
    state["degraded"] = True
    state["last_error"] = str(error)
    state["last_checked_at"] = datetime.now(timezone.utc).isoformat()


def get_component_status(component: str) -> dict:
    return dict(_component_state.get(component, {}))


def get_runtime_status() -> dict:
    components = {name: dict(state) for name, state in _component_state.items()}
    degraded = any(component.get("degraded") for component in components.values())
    return {
        "degraded": degraded,
        "components": components,
    }
