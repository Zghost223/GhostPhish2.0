from datetime import datetime

from flask import request

from app.extensions import limiter


def api_response(status, data=None, message=""):
    return {"status": status, "data": data or {}, "message": message}


def api_key_rate_limit_key():
    return request.headers.get("X-API-Key", request.remote_addr or "anonymous")


def plan_rate_limit():
    api_key = getattr(request, "api_key", None)
    if not api_key or not api_key.organization:
        return "100/hour"
    plan = api_key.organization.plan
    return {
        "free": "100/hour",
        "pro": "1000/hour",
        "enterprise": "5000/hour",
    }.get(plan, "100/hour")


def touch_api_key_usage():
    api_key = getattr(request, "api_key", None)
    if api_key:
        api_key.last_used_at = datetime.utcnow()
