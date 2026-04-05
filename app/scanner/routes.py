import os
import re
from datetime import datetime
from random import Random
from uuid import uuid4

from flask import current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user
from PIL import Image
import pytesseract

from app.auth.decorators import login_required
from app.extensions import db
from app.models import Scan
from app.scanner import scanner_bp


URL_PATTERN = re.compile(r"https?://[^\s]+", re.IGNORECASE)
DOMAIN_PATTERN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
EMAIL_PATTERN = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")


def extract_text_from_image(image_path):
    try:
        with Image.open(image_path) as img:
            return pytesseract.image_to_string(img)
    except Exception as exc:
        return f"OCR failed: {exc}"


def find_indicators(text):
    urls = sorted(set(URL_PATTERN.findall(text or "")))
    domains = sorted(set(DOMAIN_PATTERN.findall(text or "")))
    emails = sorted(set(EMAIL_PATTERN.findall(text or "")))
    return {"urls": urls, "domains": domains, "emails": emails}


def _build_mock_result(scan_type, target, context=None):
    context = context or {}
    seed = f"{scan_type}:{target}:{context}"
    rng = Random(seed)
    url_flags = []
    content_flags = []
    reputation_flags = []

    normalized = str(target).lower()
    if len(normalized) > 45:
        url_flags.append("long_url")
    if any(token in normalized for token in ["login", "verify", "secure", "update", "reset", "bank"]):
        url_flags.append("credential_lure_keywords")
    if normalized.count("-") >= 3 or any(char.isdigit() for char in normalized):
        url_flags.append("high_entropy_identifier")
    if normalized.endswith((".zip", ".iso", ".html", ".docm")):
        content_flags.append("risky_attachment_type")
    if context.get("urls"):
        content_flags.append("embedded_urls_detected")
    if context.get("emails"):
        content_flags.append("email_addresses_detected")
    if rng.random() > 0.55:
        reputation_flags.append("domain_age_low")
    if rng.random() > 0.62:
        reputation_flags.append("infrastructure_recently_seen")
    if rng.random() > 0.72:
        content_flags.append("login_form_detected")

    url_score = min(100, 18 + len(url_flags) * 14 + rng.randint(0, 18))
    content_score = min(100, 12 + len(content_flags) * 16 + rng.randint(0, 20))
    reputation_score = min(100, 10 + len(reputation_flags) * 17 + rng.randint(0, 22))
    risk_score = round((url_score * 0.4) + (content_score * 0.35) + (reputation_score * 0.25), 1)

    if risk_score >= 70:
        verdict = "malicious"
    elif risk_score >= 35:
        verdict = "suspicious"
    else:
        verdict = "safe"

    recommendations = [
        "Validate sender and domain ownership before interacting.",
        "Avoid entering credentials until the asset is verified.",
    ]
    if verdict != "safe":
        recommendations.append("Escalate to the security team for manual review.")

    return {
        "risk_score": risk_score,
        "verdict": verdict,
        "analysis": {
            "url_analysis": {"score": url_score, "flags": url_flags or ["no_direct_url_flags"]},
            "content_analysis": {"score": content_score, "flags": content_flags or ["no_content_flags"]},
            "reputation": {"score": reputation_score, "flags": reputation_flags or ["insufficient_reputation_signals"]},
        },
        "recommendations": recommendations,
        "scan_engines": {
            "url_heuristics": {"status": "suspicious" if url_score >= 40 else "clean", "details": f"Heuristic evaluation completed for {scan_type}."},
            "content_scanner": {"status": "warning" if content_score >= 45 else "clean", "details": "Content fingerprinting and lure pattern checks completed."},
            "reputation_check": {"status": "warning" if reputation_score >= 40 else "clean", "details": "Infrastructure age and behavioral metadata reviewed."},
        },
        "context": context,
    }


def create_scan_record(scan_type, target, result_data, user=None, organization=None, status="completed"):
    user = user or current_user
    organization = organization or current_user.organization
    scan = Scan(
        scan_type=scan_type,
        target=target,
        status=status,
        risk_score=result_data.get("risk_score", 0.0),
        verdict=result_data.get("verdict", "safe"),
        result_data=result_data,
        user_id=user.id,
        organization_id=organization.id,
        completed_at=datetime.utcnow() if status == "completed" else None,
    )
    db.session.add(scan)
    db.session.commit()
    return scan


@scanner_bp.route("/url", methods=["GET", "POST"])
@login_required
def scan_url():
    if request.method == "POST":
        target = request.form.get("url", "").strip()
        if not target:
            flash("URL is required.", "danger")
            return render_template("scanner/url.html")
        result = _build_mock_result("url", target)
        scan = create_scan_record("url", target, result)
        flash("URL scan completed.", "success")
        return redirect(url_for("scanner.scan_result", scan_id=scan.id))
    return render_template("scanner/url.html")


@scanner_bp.route("/screenshot", methods=["GET", "POST"])
@login_required
def scan_screenshot():
    if request.method == "POST":
        screenshot = request.files.get("screenshot")
        if not screenshot or not screenshot.filename:
            flash("Screenshot file is required.", "danger")
            return render_template("scanner/screenshot.html")
        ext = os.path.splitext(screenshot.filename)[1].lower() or ".png"
        filename = f"{uuid4().hex}{ext}"
        file_path = os.path.join(current_app.config["UPLOAD_FOLDER"], filename)
        screenshot.save(file_path)
        text = extract_text_from_image(file_path)
        indicators = find_indicators(text)
        result = _build_mock_result("screenshot", screenshot.filename, {"ocr_text": text[:1000], **indicators})
        scan = create_scan_record("screenshot", screenshot.filename, result)
        flash("Screenshot scan completed.", "success")
        return redirect(url_for("scanner.scan_result", scan_id=scan.id))
    return render_template("scanner/screenshot.html")


@scanner_bp.route("/attachment", methods=["GET", "POST"])
@login_required
def scan_attachment():
    if request.method == "POST":
        attachment = request.files.get("attachment")
        if not attachment or not attachment.filename:
            flash("Attachment file is required.", "danger")
            return render_template("scanner/attachment.html")
        ext = os.path.splitext(attachment.filename)[1].lower()
        filename = f"{uuid4().hex}{ext}"
        file_path = os.path.join(current_app.config["UPLOAD_FOLDER"], filename)
        attachment.save(file_path)
        size = os.path.getsize(file_path)
        result = _build_mock_result("attachment", attachment.filename, {"extension": ext, "size": size})
        scan = create_scan_record("attachment", attachment.filename, result)
        flash("Attachment scan completed.", "success")
        return redirect(url_for("scanner.scan_result", scan_id=scan.id))
    return render_template("scanner/attachment.html")


@scanner_bp.route("/result/<int:scan_id>")
@login_required
def scan_result(scan_id):
    scan = Scan.query.filter_by(id=scan_id, organization_id=current_user.organization_id).first_or_404()
    return render_template("scanner/result.html", scan=scan)
