"""Campaign deliveries are distinct from deduplicated recipient interactions."""

from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy


def utcnow():
    return datetime.now(timezone.utc)


db = SQLAlchemy()


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(200), nullable=False, unique=True)
    department = db.Column(db.String(80), nullable=False)


class Template(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False, unique=True)
    subject = db.Column(db.String(200), nullable=False)
    difficulty = db.Column(db.String(20), default="medium")
    body_preview = db.Column(db.Text, nullable=False)


class Campaign(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    template_id = db.Column(db.Integer, db.ForeignKey("template.id"), nullable=False)
    template = db.relationship("Template")
    status = db.Column(db.String(20), nullable=False, default="draft")
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow)
    launched_at = db.Column(db.DateTime(timezone=True))
    completed_at = db.Column(db.DateTime(timezone=True))
    report_markdown = db.Column(db.Text)


class Delivery(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    campaign_id = db.Column(db.Integer, db.ForeignKey("campaign.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    token = db.Column(db.String(64), nullable=False, unique=True)
    status = db.Column(db.String(20), nullable=False, default="pending")
    sent_at = db.Column(db.DateTime(timezone=True))
    error = db.Column(db.String(250))
    campaign = db.relationship("Campaign", backref="deliveries")
    user = db.relationship("User")
    __table_args__ = (db.UniqueConstraint("campaign_id", "user_id"),)


class Interaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    delivery_id = db.Column(db.Integer, db.ForeignKey("delivery.id"), nullable=False)
    event_type = db.Column(db.String(20), nullable=False)
    timestamp = db.Column(db.DateTime(timezone=True), default=utcnow)
    delivery = db.relationship("Delivery", backref="interactions")
    __table_args__ = (db.UniqueConstraint("delivery_id", "event_type"),)
