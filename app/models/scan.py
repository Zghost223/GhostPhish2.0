from datetime import datetime

from app.extensions import db


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    scan_type = db.Column(db.String(50), nullable=False)
    target = db.Column(db.String(1024), nullable=False)
    status = db.Column(db.String(20), nullable=False, default="pending")
    risk_score = db.Column(db.Float, nullable=False, default=0.0)
    verdict = db.Column(db.String(20), nullable=False, default="safe")
    result_data = db.Column(db.JSON, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime)

    user = db.relationship("User", back_populates="scans")
    organization = db.relationship("Organization", back_populates="scans")

    def to_dict(self):
        return {
            "id": self.id,
            "scan_type": self.scan_type,
            "target": self.target,
            "status": self.status,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "result_data": self.result_data,
            "user_id": self.user_id,
            "organization_id": self.organization_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }

    def to_summary(self):
        return {
            "id": self.id,
            "scan_type": self.scan_type,
            "target": self.target,
            "status": self.status,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
