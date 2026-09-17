from datetime import datetime
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

class User(db.Model):
    """A simulated employee enrolled in awareness campaigns (authorized targets only)."""
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(200), nullable=False, unique=True)
    department = db.Column(db.String(80))

class Template(db.Model):
    """A phishing-simulation email template (pretext)."""
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    subject = db.Column(db.String(200), nullable=False)
    difficulty = db.Column(db.String(20), default="medium")  # easy/medium/hard
    body_preview = db.Column(db.Text)

class Campaign(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    template_id = db.Column(db.Integer, db.ForeignKey("template.id"))
    template = db.relationship("Template")
    status = db.Column(db.String(20), default="draft")  # draft/launched/completed
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    launched_at = db.Column(db.DateTime)

class Interaction(db.Model):
    """One tracked event for one user in one campaign: sent / opened / clicked / submitted / reported."""
    id = db.Column(db.Integer, primary_key=True)
    campaign_id = db.Column(db.Integer, db.ForeignKey("campaign.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    event_type = db.Column(db.String(20), nullable=False)  # sent/opened/clicked/submitted/reported
    token = db.Column(db.String(64), index=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.String(255))

    campaign = db.relationship("Campaign", backref="interactions")
    user = db.relationship("User", backref="interactions")
