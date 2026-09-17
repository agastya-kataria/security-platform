#!/usr/bin/env python3
"""
PhishGuard — open-source phishing simulation & security awareness platform.

Run:
    pip install flask flask_sqlalchemy --break-system-packages
    python3 seed_data.py     # creates 100 users, 15 campaigns, 2K+ interactions
    python3 app.py           # serves on :5002

Routes:
    GET  /                              dashboard: campaign + org-wide stats
    GET  /campaigns                     list campaigns
    GET  /campaigns/<id>                campaign detail + funnel analytics
    POST /campaigns/new                 create a campaign
    POST /campaigns/<id>/launch         "send" the simulated campaign to all users
    GET  /track/open/<token>.png        1x1 tracking pixel -> logs 'opened'
    GET  /track/click/<token>           logs 'clicked', redirects to the training landing page
    POST /landing/<token>/submit        logs 'submitted' (simulated credential entry -> awareness page)
    GET  /report/<id>                   Markdown incident-style awareness report for a campaign
"""
import os
import uuid
import random
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, Response, send_file
from models import db, User, Campaign, Template, Interaction

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{os.path.join(BASE_DIR, 'data', 'phishguard.db')}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db.init_app(app)

PIXEL_GIF = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b"
)

def log_event(campaign_id, token, event_type):
    interaction = Interaction.query.filter_by(campaign_id=campaign_id, token=token).first()
    if not interaction:
        return
    # avoid duplicate identical events (e.g. image prefetching double-firing 'opened')
    existing = Interaction.query.filter_by(
        campaign_id=campaign_id, user_id=interaction.user_id, event_type=event_type).first()
    if existing:
        return
    db.session.add(Interaction(
        campaign_id=campaign_id, user_id=interaction.user_id, event_type=event_type,
        token=token, ip_address=request.remote_addr, user_agent=request.headers.get("User-Agent", "")[:255],
    ))
    db.session.commit()

@app.route("/")
def dashboard():
    campaigns = Campaign.query.order_by(Campaign.created_at.desc()).all()
    total_users = User.query.count()
    total_interactions = Interaction.query.count()
    click_rate = _org_click_rate()
    return render_template("dashboard.html", campaigns=campaigns, total_users=total_users,
                            total_interactions=total_interactions, click_rate=click_rate)

def _org_click_rate():
    sent = Interaction.query.filter_by(event_type="sent").count()
    clicked = Interaction.query.filter_by(event_type="clicked").count()
    return round(100 * clicked / sent, 1) if sent else 0.0

@app.route("/campaigns")
def campaigns_list():
    campaigns = Campaign.query.order_by(Campaign.created_at.desc()).all()
    templates = Template.query.all()
    return render_template("campaigns.html", campaigns=campaigns, templates=templates)

@app.route("/campaigns/new", methods=["POST"])
def campaign_new():
    c = Campaign(name=request.form["name"], template_id=request.form["template_id"])
    db.session.add(c)
    db.session.commit()
    return redirect(url_for("campaigns_list"))

@app.route("/campaigns/<int:campaign_id>/launch", methods=["POST"])
def campaign_launch(campaign_id):
    campaign = Campaign.query.get_or_404(campaign_id)
    if campaign.status == "draft":
        for u in User.query.all():
            token = uuid.uuid4().hex
            db.session.add(Interaction(campaign_id=campaign.id, user_id=u.id,
                                        event_type="sent", token=token))
        campaign.status = "launched"
        campaign.launched_at = datetime.utcnow()
        db.session.commit()
    return redirect(url_for("campaign_detail", campaign_id=campaign.id))

@app.route("/campaigns/<int:campaign_id>")
def campaign_detail(campaign_id):
    campaign = Campaign.query.get_or_404(campaign_id)
    stats = _funnel(campaign_id)
    by_dept = _by_department(campaign_id)
    return render_template("campaign_detail.html", campaign=campaign, stats=stats, by_dept=by_dept)

def _funnel(campaign_id):
    counts = {}
    for et in ["sent", "opened", "clicked", "submitted", "reported"]:
        counts[et] = (Interaction.query
                      .filter_by(campaign_id=campaign_id, event_type=et)
                      .distinct(Interaction.user_id).count())
    return counts

def _by_department(campaign_id):
    rows = (db.session.query(User.department, Interaction.event_type, db.func.count(Interaction.id))
            .join(Interaction, Interaction.user_id == User.id)
            .filter(Interaction.campaign_id == campaign_id)
            .group_by(User.department, Interaction.event_type).all())
    out = {}
    for dept, event_type, cnt in rows:
        out.setdefault(dept, {})[event_type] = cnt
    return out

@app.route("/track/open/<token>.png")
def track_open(token):
    interaction = Interaction.query.filter_by(token=token).first()
    if interaction:
        log_event(interaction.campaign_id, token, "opened")
    return Response(PIXEL_GIF, mimetype="image/gif")

@app.route("/track/click/<token>")
def track_click(token):
    interaction = Interaction.query.filter_by(token=token).first()
    if interaction:
        log_event(interaction.campaign_id, token, "clicked")
    return redirect(url_for("landing_page", token=token))

@app.route("/landing/<token>")
def landing_page(token):
    interaction = Interaction.query.filter_by(token=token).first()
    campaign = Campaign.query.get(interaction.campaign_id) if interaction else None
    return render_template("landing.html", token=token, campaign=campaign)

@app.route("/landing/<token>/submit", methods=["POST"])
def landing_submit(token):
    interaction = Interaction.query.filter_by(token=token).first()
    if interaction:
        log_event(interaction.campaign_id, token, "submitted")
    # NOTE: this is a simulation — no real credentials are ever stored, only the fact
    # that the user would have submitted something is logged, for training purposes.
    return render_template("awareness.html")

@app.route("/report/<int:campaign_id>")
def report(campaign_id):
    campaign = Campaign.query.get_or_404(campaign_id)
    stats = _funnel(campaign_id)
    sent = stats.get("sent", 0)
    lines = [
        f"# Security Awareness Report — {campaign.name}",
        f"**Template:** {campaign.template.name if campaign.template else 'n/a'}  ",
        f"**Launched:** {campaign.launched_at}  ",
        f"**Recipients:** {sent}\n",
        "## Funnel",
        "| Stage | Users | % of sent |",
        "|---|---|---|",
    ]
    for stage in ["sent", "opened", "clicked", "submitted", "reported"]:
        n = stats.get(stage, 0)
        pct = round(100 * n / sent, 1) if sent else 0
        lines.append(f"| {stage} | {n} | {pct}% |")
    lines.append("\n## Interpretation")
    click_rate = round(100 * stats.get("clicked", 0) / sent, 1) if sent else 0
    submit_rate = round(100 * stats.get("submitted", 0) / sent, 1) if sent else 0
    report_rate = round(100 * stats.get("reported", 0) / sent, 1) if sent else 0
    lines.append(f"- **Click rate:** {click_rate}% — industry benchmark is typically 10-20% for a "
                 f"moderately convincing pretext.")
    lines.append(f"- **Credential-submit rate:** {submit_rate}% — this is the group needing "
                 f"targeted follow-up training.")
    lines.append(f"- **Report rate:** {report_rate}% — users who correctly flagged the email; "
                 f"this is the metric you want trending up campaign over campaign.")
    md = "\n".join(lines)
    return Response(md, mimetype="text/markdown")

if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "data"), exist_ok=True)
    with app.app_context():
        db.create_all()
    app.run(host="0.0.0.0", port=5002, debug=True)
