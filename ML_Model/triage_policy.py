"""Risk-based recommendations shared by the console and the investigation worker."""
import json
import math

from frontend_db_setup import CONFIG_PATH


DEFAULT_CONFIG = {
    "escalate_threshold": 80,
    "monitor_threshold": 55,
    "cooldown_seconds": 120,
    "analyst_name": "Analyst",
}


def validate_thresholds(settings):
    monitor, escalate = settings["monitor_threshold"], settings["escalate_threshold"]
    if not (type(monitor) is int and type(escalate) is int and 0 <= monitor < escalate <= 100):
        raise ValueError("Monitor threshold must be lower than escalate threshold, both within 0–100.")


def load_settings(path=None):
    settings = DEFAULT_CONFIG.copy()
    try:
        with (path or CONFIG_PATH).open(encoding="utf-8") as stream:
            saved = json.load(stream)
        if isinstance(saved, dict):
            settings.update(saved)
        validate_thresholds(settings)
    except (OSError, ValueError):
        # Retain other settings from older files with an invalid threshold pair.
        for key in ("monitor_threshold", "escalate_threshold"):
            settings[key] = DEFAULT_CONFIG[key]
    return settings


def case_score(analysis, severity):
    raw = analysis.get("risk_score")
    if raw is None:
        return 75 if severity == "HIGH" else 50
    try:
        value = float(raw)
    except (ValueError, TypeError):
        return 0
    if not math.isfinite(value):
        return 0
    if 0 < value <= 1:  # Preserve the console's legacy fractional score format.
        value *= 100
    return math.floor(min(100, max(0, value)) + 0.5)


def recommend(score, settings):
    if score >= settings["escalate_threshold"]:
        return {"verdict": "escalate", "action": "Escalate to Tier-2"}
    if score >= settings["monitor_threshold"]:
        return {"verdict": "monitor", "action": "Monitor host"}
    return {"verdict": "resolve", "action": "Low priority"}
