from flask import flash, redirect, render_template, request, session, url_for
from flask_jwt_extended import create_access_token
from flask_login import current_user, login_user, logout_user

from app.auth import auth_bp
from app.auth.decorators import login_required
from app.extensions import db
from app.models import Organization, User


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()
        if not user or not user.check_password(password) or not user.is_active:
            flash("Invalid credentials.", "danger")
            return render_template("auth/login.html")
        login_user(user)
        session["jwt_token"] = create_access_token(identity=str(user.id), additional_claims={"role": user.role})
        flash("Signed in successfully.", "success")
        next_url = request.args.get("next") or url_for("dashboard.index")
        return redirect(next_url)
    return render_template("auth/login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        org_name = request.form.get("organization_name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not all([org_name, username, email, password]):
            flash("All fields are required.", "danger")
            return render_template("auth/register.html")
        if User.query.filter((User.email == email) | (User.username == username)).first():
            flash("Email or username already exists.", "danger")
            return render_template("auth/register.html")
        if Organization.query.filter_by(name=org_name).first():
            flash("Organization name already exists.", "danger")
            return render_template("auth/register.html")
        organization = Organization(name=org_name, plan="free", max_scans_per_day=50)
        user = User(email=email, username=username, role="admin", organization=organization)
        user.set_password(password)
        db.session.add(organization)
        db.session.add(user)
        db.session.commit()
        login_user(user)
        session["jwt_token"] = create_access_token(identity=str(user.id), additional_claims={"role": user.role})
        flash("Workspace created successfully.", "success")
        return redirect(url_for("dashboard.index"))
    return render_template("auth/register.html")


@auth_bp.route("/logout")
def logout():
    logout_user()
    session.pop("jwt_token", None)
    flash("Signed out.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if username:
            existing = User.query.filter(User.username == username, User.id != current_user.id).first()
            if existing:
                flash("Username already in use.", "danger")
                return render_template("auth/profile.html")
            current_user.username = username
        if password:
            current_user.set_password(password)
        db.session.commit()
        session["jwt_token"] = create_access_token(identity=str(current_user.id), additional_claims={"role": current_user.role})
        flash("Profile updated.", "success")
        return redirect(url_for("auth.profile"))
    return render_template("auth/profile.html")
