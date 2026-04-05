from functools import wraps

from flask import jsonify, redirect, request, session, url_for
from flask_login import current_user

from app.models import APIKey


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for("auth.login", next=request.url))
        return view(*args, **kwargs)

    return wrapped


def api_key_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        raw_key = request.headers.get("X-API-Key", "").strip()
        if not raw_key:
            return jsonify({"status": "error", "data": {}, "message": "Missing API key"}), 401
        api_key = APIKey.query.filter_by(key=raw_key, is_active=True).first()
        if not api_key:
            return jsonify({"status": "error", "data": {}, "message": "Invalid API key"}), 401
        request.api_key = api_key
        request.api_user = api_key.user
        request.api_org = api_key.organization
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for("auth.login", next=request.url))
        if current_user.role != "admin":
            return redirect(url_for("dashboard.index"))
        return view(*args, **kwargs)

    return wrapped
