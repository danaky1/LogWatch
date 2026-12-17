"""Validated source adapters and detection policy; no executable configuration."""
import hashlib
import json
from pathlib import Path


DEFAULT_RULES = {
    "authentication_failure": ("brute_force", 5, 60, "high"),
    "access_denied": ("forbidden_access", 5, 60, "medium"),
    "dependency_unavailable": ("database_unavailable", 1, 60, "high"),
}
FIELDS = {"message", "timestamp", "event_id", "source_ip", "level", "method", "route", "http_status", "sqlstate"}
CATEGORIES = {*DEFAULT_RULES, "normal", "unknown"}


def load_policy(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) - {"version", "sources", "rules", "matches", "max_event_age_hours"}:
        raise ValueError("Unknown policy fields")
    if type(data.get("version")) is not int or data["version"] != 1:
        raise ValueError("Policy version must be 1")
    rules = dict(DEFAULT_RULES)
    overrides = data.get("rules", {})
    if not isinstance(overrides, dict) or set(overrides) - DEFAULT_RULES.keys():
        raise ValueError("Unknown rule category")
    for category, values in overrides.items():
        if not isinstance(values, dict) or set(values) - {"threshold", "window_seconds", "severity", "enabled"}:
            raise ValueError("Invalid rule settings")
        kind, threshold, window, severity = rules[category]
        threshold, window, severity = values.get("threshold", threshold), values.get("window_seconds", window), values.get("severity", severity)
        if type(threshold) is not int or not 1 <= threshold <= 10000:
            raise ValueError("Rule threshold must be 1..10000")
        if type(window) is not int or not 1 <= window <= 86400 or not isinstance(severity, str) or severity not in ("high", "medium", "low"):
            raise ValueError("Invalid rule window or severity")
        if type(values.get("enabled", True)) is not bool:
            raise ValueError("enabled must be boolean")
        if values.get("enabled", True):
            rules[category] = kind, threshold, window, severity
        else:
            rules.pop(category)
    sources = data.get("sources", {})
    if not isinstance(sources, dict) or len(sources) > 200:
        raise ValueError("sources must be an object with at most 200 services")
    for service, adapter in sources.items():
        if not service or len(service) > 200 or not isinstance(adapter, dict) or set(adapter) - {"fields"}:
            raise ValueError("Invalid source adapter")
        fields = adapter.get("fields", {})
        if not isinstance(fields, dict) or set(fields) - FIELDS:
            raise ValueError("Unknown normalized field")
        if any(not isinstance(value, str) or not value or len(value) > 200 for value in fields.values()):
            raise ValueError("Field paths must be strings of 1..200 characters")
    matches = data.get("matches", [])
    if not isinstance(matches, list) or len(matches) > 200:
        raise ValueError("matches must be a list of at most 200 entries")
    for match in matches:
        if not isinstance(match, dict) or set(match) - {"service", "when", "contains", "category", "recovery"}:
            raise ValueError("Unknown match fields")
        if not isinstance(match.get("service"), str) or not match["service"] or len(match["service"]) > 200:
            raise ValueError("Every match needs an exact service")
        conditions = match.get("when", {})
        if not isinstance(conditions, dict) or set(conditions) - FIELDS:
            raise ValueError("Invalid match conditions")
        for field, value in conditions.items():
            if field == "http_status":
                if type(value) is not int or not 100 <= value <= 599:
                    raise ValueError("http_status must be 100..599")
            elif not isinstance(value, str) or not value or len(value) > 16000:
                raise ValueError("Match values must be nonempty strings")
        if not isinstance(match.get("contains", ""), str) or len(match.get("contains", "")) > 1000:
            raise ValueError("contains must be a string of at most 1000 characters")
        if not conditions and not match.get("contains"):
            raise ValueError("Every match needs conditions or contains")
        if not isinstance(match.get("category"), str) or match["category"] not in CATEGORIES or type(match.get("recovery", False)) is not bool:
            raise ValueError("Invalid category or recovery flag")
        if match.get("recovery") and match["category"] != "normal":
            raise ValueError("Recovery markers must be normal events")
    age = data.get("max_event_age_hours", 24)
    if type(age) is not int or not 1 <= age <= 8760:
        raise ValueError("max_event_age_hours must be 1..8760")
    return data, rules


class PolicyClassifier:
    def __init__(self, base, path):
        self.data, self.rules = load_policy(path)
        self.base = base
        digest = hashlib.sha256(json.dumps(self.data, sort_keys=True, ensure_ascii=True).encode()).hexdigest()[:12]
        self.name = f"{base.name}-policy-{digest}"
        self.max_event_age_hours = self.data.get("max_event_age_hours", 24)

    def adapt(self, record):
        if not isinstance(record, dict):
            return record
        service = record.get("service", record.get("container_name", "unknown"))
        fields = self.data.get("sources", {}).get(service, {}).get("fields", {}) if isinstance(service, str) else {}
        if not fields:
            return record
        content = record
        if isinstance(record.get("log"), str):
            try:
                inner = json.loads(record["log"])
                if isinstance(inner, dict):
                    content = {**record, **inner}
            except (ValueError, RecursionError):
                pass
        adapted = dict(content)
        # An adapter owns the source identity; inner JSON cannot overwrite it.
        adapted["service"] = service
        adapted.pop("log", None)
        for target, path in fields.items():
            value = content
            for part in path.split("."):
                value = value.get(part) if isinstance(value, dict) else None
            if value is not None:
                adapted[target] = value
        return adapted

    def predict_event(self, event):
        from logwatch.classification import predict_event
        for index, match in enumerate(self.data.get("matches", [])):
            if (event["service"] == match["service"]
                    and all(event.get(key) == value for key, value in match.get("when", {}).items())
                    and match.get("contains", "").casefold() in event["message"].casefold()):
                return {"category": match["category"], "confidence": None, "classifier": self.name,
                        "decision_source": "policy", "decision_reason": f"policy_match_{index + 1}",
                        "recovery": int(match.get("recovery", False))}
        return {**predict_event(self.base, event), "classifier": self.name}
