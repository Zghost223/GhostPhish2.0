import os
import sys
from pathlib import Path

from flask import Flask, redirect, url_for

from app.config import config_map
from app.extensions import cors, db, jwt, limiter, login_manager, migrate


def create_app(config_name="development"):
    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(config_map[config_name])

    upload_folder = Path(app.config["UPLOAD_FOLDER"])
    if not upload_folder.is_absolute():
        upload_folder = Path(app.root_path).parent / upload_folder
    upload_folder.mkdir(parents=True, exist_ok=True)
    app.config["UPLOAD_FOLDER"] = str(upload_folder)

    db.init_app(app)
    migrate.init_app(app, db)
    jwt.init_app(app)
    limiter.init_app(app)
    cors.init_app(app)
    login_manager.init_app(app)

    from app.models import APIKey, Organization, Scan, User

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    from app.auth import auth_bp
    from app.scanner import scanner_bp
    from app.dashboard import dashboard_bp
    from app.api import api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(scanner_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(api_bp, url_prefix="/api/v1")

    @app.route("/")
    def root():
        return redirect(url_for("dashboard.index"))

    should_create_tables = app.config.get("DEBUG", False) and "db" not in sys.argv
    if should_create_tables:
        with app.app_context():
            db.create_all()

    return app
