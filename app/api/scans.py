import os
from uuid import uuid4

from flask import current_app, jsonify, request

from app.api import api_bp
from app.api.middleware import api_key_rate_limit_key, api_response, plan_rate_limit, touch_api_key_usage
from app.auth.decorators import api_key_required
from app.extensions import db, limiter
from app.models import Scan
from app.scanner.routes import _build_mock_result, create_scan_record, find_indicators


@api_bp.route("/scan/url", methods=["POST"])
@api_key_required
@limiter.limit(plan_rate_limit, key_func=api_key_rate_limit_key)
def api_scan_url():
    payload = request.get_json(silent=True) or {}
    target = payload.get("url", "").strip()
    if not target:
        return jsonify(api_response("error", {}, "URL is required")), 400
    result = _build_mock_result("url", target)
    scan = create_scan_record("url", target, result, user=request.api_user, organization=request.api_org)
    touch_api_key_usage()
    db.session.commit()
    return jsonify(api_response("success", {"scan": scan.to_dict()}, "URL scan completed")), 201


@api_bp.route("/scan/file", methods=["POST"])
@api_key_required
@limiter.limit(plan_rate_limit, key_func=api_key_rate_limit_key)
def api_scan_file():
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify(api_response("error", {}, "File upload is required")), 400
    ext = os.path.splitext(uploaded.filename)[1].lower()
    filename = f"{uuid4().hex}{ext}"
    file_path = os.path.join(current_app.config["UPLOAD_FOLDER"], filename)
    uploaded.save(file_path)
    result = _build_mock_result("attachment", uploaded.filename, {"extension": ext, "size": os.path.getsize(file_path)})
    scan = create_scan_record("attachment", uploaded.filename, result, user=request.api_user, organization=request.api_org)
    touch_api_key_usage()
    db.session.commit()
    return jsonify(api_response("success", {"scan": scan.to_dict()}, "File scan completed")), 201


@api_bp.route("/scan/text", methods=["POST"])
@api_key_required
@limiter.limit(plan_rate_limit, key_func=api_key_rate_limit_key)
def api_scan_text():
    payload = request.get_json(silent=True) or {}
    text = payload.get("text", "")
    if not text.strip():
        return jsonify(api_response("error", {}, "Text is required")), 400
    indicators = find_indicators(text)
    target = indicators["urls"][0] if indicators["urls"] else text[:80]
    result = _build_mock_result("email", target, {"text_excerpt": text[:500], **indicators})
    scan = create_scan_record("email", target, result, user=request.api_user, organization=request.api_org)
    touch_api_key_usage()
    db.session.commit()
    return jsonify(api_response("success", {"scan": scan.to_dict(), "indicators": indicators}, "Text scan completed")), 201


@api_bp.route("/scans", methods=["GET"])
@api_key_required
@limiter.limit(plan_rate_limit, key_func=api_key_rate_limit_key)
def api_list_scans():
    page = request.args.get("page", default=1, type=int)
    per_page = min(request.args.get("per_page", default=20, type=int), 100)
    query = Scan.query.filter_by(organization_id=request.api_org.id)

    scan_type = request.args.get("scan_type", "").strip()
    verdict = request.args.get("verdict", "").strip()
    if scan_type:
        query = query.filter_by(scan_type=scan_type)
    if verdict:
        query = query.filter_by(verdict=verdict)

    pagination = query.order_by(Scan.created_at.desc()).paginate(page=page, per_page=per_page, error_out=False)
    touch_api_key_usage()
    db.session.commit()
    return jsonify(
        api_response(
            "success",
            {
                "items": [scan.to_summary() for scan in pagination.items],
                "pagination": {
                    "page": pagination.page,
                    "pages": pagination.pages,
                    "per_page": pagination.per_page,
                    "total": pagination.total,
                },
            },
            "Scans retrieved",
        )
    )


@api_bp.route("/scans/<int:scan_id>", methods=["GET"])
@api_key_required
@limiter.limit(plan_rate_limit, key_func=api_key_rate_limit_key)
def api_get_scan(scan_id):
    scan = Scan.query.filter_by(id=scan_id, organization_id=request.api_org.id).first()
    if not scan:
        return jsonify(api_response("error", {}, "Scan not found")), 404
    touch_api_key_usage()
    db.session.commit()
    return jsonify(api_response("success", {"scan": scan.to_dict()}, "Scan retrieved"))
