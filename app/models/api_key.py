import secrets
from datetime import datetime

from app.extensions import db


class APIKey(db.Model):
    __tablename__ = "api_keys"

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(128), unique=True, index=True, nullable=False)
    name = db.Column(db.String(255), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id"), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    last_used_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    user = db.relationship("User", back_populates="api_keys")
    organization = db.relationship("Organization", back_populates="api_keys")

    @classmethod
    def generate(cls):
        return secrets.token_hex(32)

    def to_dict(self, include_secret=False):
        data = {
            "id": self.id,
            "name": self.name,
            "user_id": self.user_id,
            "organization_id": self.organization_id,
            "is_active": self.is_active,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
        if include_secret:
            data["key"] = self.key
        return data
