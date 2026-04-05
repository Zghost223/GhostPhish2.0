from flask import Blueprint


scanner_bp = Blueprint("scanner", __name__, url_prefix="/scan")

from app.scanner import routes
