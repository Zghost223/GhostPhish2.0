from flask import jsonify, request

from app.api import api_bp
from app.api.middleware import api_key_rate_limit_key, api_response, plan_rate_limit, touch_api_key_usage
from app.auth.decorators import api_key_required
from app.extensions import db, limiter
from app.models import User


@api_bp.route("/user/me", methods=["GET"])
@api_key_required
@limiter.limit(plan_rate_limit, key_func=api_key_rate_limit_key)
def api_user_me():
    touch_api_key_usage()
    db.session.commit()
    return jsonify(api_response("success", {"user": request.api_user.to_dict()}, "Current user retrieved"))


@api_bp.route("/users", methods=["GET"])
@api_key_required
@limiter.limit(plan_rate_limit, key_func=api_key_rate_limit_key)
def api_users():
    if request.api_user.role != "admin":
        return jsonify(api_response("error", {}, "Admin role required")), 403
    users = User.query.filter_by(organization_id=request.api_org.id).order_by(User.created_at.asc()).all()
    touch_api_key_usage()
    db.session.commit()
    return jsonify(api_response("success", {"users": [user.to_dict() for user in users]}, "Users retrieved"))
