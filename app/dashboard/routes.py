import secrets
from datetime import datetime, timedelta

from flask import flash, redirect, render_template, request, url_for
from flask_login import current_user

from app.auth.decorators import login_required
from app.dashboard import dashboard_bp
from app.extensions import db
from app.models import APIKey, Scan, User


@dashboard_bp.route("")
@login_required
def index():
    org_id = current_user.organization_id
    scans_query = Scan.query.filter_by(organization_id=org_id)
    total_scans = scans_query.count()
    threats_detected = scans_query.filter(Scan.verdict.in_(["suspicious", "malicious"])).count()
    risk_distribution = {
        "safe": scans_query.filter_by(verdict="safe").count(),
        "suspicious": scans_query.filter_by(verdict="suspicious").count(),
        "malicious": scans_query.filter_by(verdict="malicious").count(),
    }
    recent_scans = scans_query.order_by(Scan.created_at.desc()).limit(8).all()
    all_scans = scans_query.all()
    avg_risk = round(sum(scan.risk_score for scan in all_scans) / len(all_scans), 1) if all_scans else 0
    active_api_keys = APIKey.query.filter_by(organization_id=org_id, is_active=True).count()
    return render_template(
        "dashboard/index.html",
        total_scans=total_scans,
        threats_detected=threats_detected,
        risk_distribution=risk_distribution,
        recent_scans=recent_scans,
        avg_risk=avg_risk,
        active_api_keys=active_api_keys,
    )


@dashboard_bp.route("/history")
@login_required
def history():
    page = request.args.get("page", default=1, type=int)
    query = Scan.query.filter_by(organization_id=current_user.organization_id)

    search = request.args.get("search", "").strip()
    scan_type = request.args.get("scan_type", "").strip()
    verdict = request.args.get("verdict", "").strip()
    created_date = request.args.get("created_date", "").strip()

    if search:
        query = query.filter(Scan.target.ilike(f"%{search}%"))
    if scan_type:
        query = query.filter_by(scan_type=scan_type)
    if verdict:
        query = query.filter_by(verdict=verdict)
    if created_date:
        try:
            date_obj = datetime.strptime(created_date, "%Y-%m-%d")
            next_day = date_obj + timedelta(days=1)
            query = query.filter(Scan.created_at >= date_obj, Scan.created_at < next_day)
        except ValueError:
            flash("Invalid date filter.", "danger")

    pagination = query.order_by(Scan.created_at.desc()).paginate(page=page, per_page=10, error_out=False)
    return render_template(
        "dashboard/scan_history.html",
        pagination=pagination,
        scans=pagination.items,
        filters={
            "search": search,
            "scan_type": scan_type,
            "verdict": verdict,
            "created_date": created_date,
        },
    )


@dashboard_bp.route("/analytics")
@login_required
def analytics():
    org_scans = Scan.query.filter_by(organization_id=current_user.organization_id).order_by(Scan.created_at.desc()).all()
    latest = org_scans[:30]
    trend_map = {}
    for scan in reversed(latest):
        key = scan.created_at.strftime("%Y-%m-%d")
        trend_map[key] = trend_map.get(key, 0) + 1
    scan_trends = [{"label": key, "value": value} for key, value in trend_map.items()]

    threat_types = {"url": 0, "screenshot": 0, "attachment": 0, "email": 0}
    for scan in org_scans:
        threat_types[scan.scan_type] = threat_types.get(scan.scan_type, 0) + 1

    avg_risk = round(sum(scan.risk_score for scan in org_scans) / len(org_scans), 1) if org_scans else 0
    return render_template(
        "dashboard/analytics.html",
        scan_trends=scan_trends,
        threat_types=threat_types,
        avg_risk=avg_risk,
        total_scans=len(org_scans),
    )


@dashboard_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        action = request.form.get("action")
        if current_user.role != "admin":
            flash("Admin access required.", "danger")
            return redirect(url_for("dashboard.settings"))

        if action == "update_org":
            name = request.form.get("organization_name", "").strip()
            plan = request.form.get("plan", current_user.organization.plan).strip() or current_user.organization.plan
            max_scans = request.form.get("max_scans_per_day", type=int) or current_user.organization.max_scans_per_day
            if name:
                current_user.organization.name = name
            current_user.organization.plan = plan
            current_user.organization.max_scans_per_day = max_scans
            db.session.commit()
            flash("Organization settings updated.", "success")
        elif action == "create_api_key":
            key_name = request.form.get("key_name", "").strip() or "Primary API Key"
            raw_key = APIKey.generate()
            api_key = APIKey(
                key=raw_key,
                name=key_name,
                user_id=current_user.id,
                organization_id=current_user.organization_id,
            )
            db.session.add(api_key)
            db.session.commit()
            flash(f"API key created: {raw_key}", "success")
        elif action == "revoke_api_key":
            api_key = APIKey.query.filter_by(id=request.form.get("api_key_id", type=int), organization_id=current_user.organization_id).first()
            if api_key:
                api_key.is_active = False
                db.session.commit()
                flash("API key revoked.", "success")
        elif action == "invite_user":
            email = request.form.get("invite_email", "").strip().lower()
            username = request.form.get("invite_username", "").strip()
            role = request.form.get("invite_role", "viewer").strip()
            if not email or not username:
                flash("Username and email are required.", "danger")
            elif User.query.filter((User.email == email) | (User.username == username)).first():
                flash("User already exists.", "danger")
            else:
                temp_password = secrets.token_urlsafe(10)
                user = User(email=email, username=username, role=role, organization_id=current_user.organization_id)
                user.set_password(temp_password)
                db.session.add(user)
                db.session.commit()
                flash(f"User created with temporary password: {temp_password}", "success")
        elif action == "remove_user":
            user = User.query.filter_by(id=request.form.get("user_id", type=int), organization_id=current_user.organization_id).first()
            if user and user.id != current_user.id:
                db.session.delete(user)
                db.session.commit()
                flash("User removed.", "success")
            else:
                flash("Cannot remove the current user.", "danger")
        return redirect(url_for("dashboard.settings"))

    api_keys = APIKey.query.filter_by(organization_id=current_user.organization_id).order_by(APIKey.created_at.desc()).all()
    team_members = User.query.filter_by(organization_id=current_user.organization_id).order_by(User.created_at.asc()).all()
    return render_template("dashboard/settings.html", api_keys=api_keys, team_members=team_members)
