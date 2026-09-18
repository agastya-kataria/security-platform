"""Local phishing-awareness campaigns; delivery is restricted to the lab mail sink."""

import os
import secrets
import smtplib
from email.message import EmailMessage
from html import escape
from pathlib import Path

from flask import Flask, Response, abort, flash, redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFProtect
from models import Campaign, Delivery, Interaction, Template, User, db, utcnow
from sqlalchemy.exc import IntegrityError

PIXEL = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b"
)


def funnel(campaign_id=None):
    deliveries = Delivery.query
    if campaign_id is not None:
        deliveries = deliveries.filter_by(campaign_id=campaign_id)
    counts = {
        status: deliveries.filter_by(status=status).count()
        for status in ("pending", "sending", "sent", "failed")
    }
    counts["selected"] = deliveries.count()
    for kind in ("opened", "clicked", "submitted", "reported"):
        events = db.session.query(db.func.count(db.distinct(Interaction.delivery_id))).join(
            Delivery
        )
        if campaign_id is not None:
            events = events.filter(Delivery.campaign_id == campaign_id)
        counts[kind] = events.filter(Interaction.event_type == kind).scalar()
    return counts


def department_stats(campaign_id):
    result = {}
    for delivery in Delivery.query.filter_by(campaign_id=campaign_id).all():
        bucket = result.setdefault(delivery.user.department, {})
        bucket[delivery.status] = bucket.get(delivery.status, 0) + 1
        for interaction in delivery.interactions:
            bucket[interaction.event_type] = bucket.get(interaction.event_type, 0) + 1
    return result


def awareness_report(campaign):
    stats = funnel(campaign.id)
    lines = [
        f"# Security awareness report — {campaign.name}",
        "",
        f"Template: {campaign.template.name}",
        f"Status: {campaign.status}",
        f"Selected: {stats['selected']}; delivered to sandbox: {stats['sent']}; failed: {stats['failed']}",
        f"Unconfirmed deliveries: {stats['sending']}",
        "",
        "| Interaction | Unique recipients | % of delivered |",
        "|---|---:|---:|",
    ]
    for kind in ("opened", "clicked", "submitted", "reported"):
        percentage = 100 * stats[kind] / stats["sent"] if stats["sent"] else 0
        lines.append(f"| {kind} | {stats[kind]} | {percentage:.1f}% |")
    lines.extend(
        [
            "",
            "## Department breakdown",
            "",
            "| Department | Delivered | Clicked | Submitted | Reported |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for department, counts in sorted(department_stats(campaign.id).items()):
        lines.append(
            f"| {department} | {counts.get('sent', 0)} | {counts.get('clicked', 0)} | "
            f"{counts.get('submitted', 0)} | {counts.get('reported', 0)} |"
        )
    lines.extend(
        [
            "",
            "## Follow-up",
            "",
            "Offer additional training to recipients who clicked or simulated a submission.",
            "Tracking pixels can be blocked or prefetched; opens do not establish that a person read a message.",
            "Clicks, submissions, and reports are independent observations; missing opens are not inferred.",
            "These results describe this local exercise, not an industry benchmark.",
        ]
    )
    return "\n".join(lines) + "\n"


def message_for(delivery, base_url):
    campaign = delivery.campaign
    token = delivery.token
    click = f"{base_url}/track/click/{token}"
    report = f"{base_url}/report-phishing/{token}"
    pixel = f"{base_url}/track/open/{token}.gif"
    message = EmailMessage()
    message["Subject"] = campaign.template.subject
    message["From"] = "PhishGuard Lab <awareness@example.test>"
    message["To"] = delivery.user.email
    message["Message-ID"] = f"<{token}@phishguard.example.test>"
    message.set_content(
        f"{campaign.template.body_preview}\n\nReview: {click}\nReport phishing: {report}\n\nAuthorized local training exercise."
    )
    message.add_alternative(
        f"<p>{escape(campaign.template.body_preview)}</p>"
        f'<p><a href="{click}">Review request</a></p>'
        f'<p><a href="{report}">Report phishing</a></p>'
        f'<img src="{pixel}" alt="" width="1" height="1">'
        "<p>Authorized local training exercise.</p>",
        subtype="html",
    )
    return message


def deliver(app, campaign):
    for delivery in campaign.deliveries:
        # Claim each pending/failed item before SMTP. A crash in sending state is
        # ambiguous and is intentionally not retried automatically.
        claimed = Delivery.query.filter(
            Delivery.id == delivery.id, Delivery.status.in_(["pending", "failed"])
        ).update({"status": "sending", "error": None}, synchronize_session=False)
        db.session.commit()
        if not claimed:
            continue
        try:
            message = message_for(delivery, app.config["BASE_URL"])
            if app.config.get("MAIL_SENDER"):
                app.config["MAIL_SENDER"](message)
            else:
                with smtplib.SMTP(
                    app.config["SMTP_HOST"], app.config["SMTP_PORT"], timeout=5
                ) as smtp:
                    smtp.send_message(message)
        except (OSError, smtplib.SMTPException) as exc:
            delivery.status = "failed"
            delivery.error = type(exc).__name__
        else:
            delivery.status = "sent"
            delivery.sent_at = utcnow()
        db.session.commit()


def create_app(config=None):
    app = Flask(__name__)
    data_dir = Path(
        os.environ.get(
            "PHISHGUARD_DATA_DIR", str(Path(__file__).resolve().parents[1] / "artifacts/phishguard")
        )
    )
    app.config.update(
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{data_dir / 'phishguard.db'}",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY=os.environ.get("PHISHGUARD_SECRET_KEY"),
        BASE_URL=os.environ.get("PHISHGUARD_BASE_URL", "http://localhost:5002").rstrip("/"),
        SMTP_HOST=os.environ.get("SMTP_HOST", "localhost"),
        SMTP_PORT=int(os.environ.get("SMTP_PORT", "1025")),
        MAX_CONTENT_LENGTH=65536,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    app.config.update(config or {})
    if app.config["SMTP_HOST"] not in {"localhost", "127.0.0.1", "mailpit"}:
        raise ValueError("This release supports only the local Mailpit sink")
    if not app.config.get("TESTING"):
        data_dir.mkdir(parents=True, exist_ok=True)
    if not app.config["SECRET_KEY"]:
        key_file = data_dir / ".session-key"
        try:
            with key_file.open("x") as output:
                key_file.chmod(0o600)
                output.write(secrets.token_hex(32))
        except FileExistsError:
            pass
        app.config["SECRET_KEY"] = key_file.read_text()
    db.init_app(app)
    CSRFProtect(app)
    with app.app_context():
        db.create_all()

    def get_campaign(identity):
        return db.get_or_404(Campaign, identity)

    def get_delivery(token, active=True):
        delivery = Delivery.query.filter_by(token=token).first_or_404()
        if delivery.status != "sent":
            abort(404)
        if active and delivery.campaign.status == "completed":
            abort(410, description="This campaign has completed")
        return delivery

    def log_event(delivery, kind):
        db.session.add(Interaction(delivery_id=delivery.id, event_type=kind))
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()  # duplicate event, including concurrent requests

    def campaign_form(campaign=None):
        name = request.form.get("name", "").strip()
        if not name or len(name) > 150 or any(ord(c) < 32 for c in name) or "|" in name:
            abort(
                400, description="Campaign name must be 1–150 characters without controls or pipes"
            )
        try:
            template_id = int(request.form.get("template_id", ""))
            recipients = set(map(int, request.form.getlist("recipients")))
        except ValueError:
            abort(400, description="Invalid template or recipient selection")
        if not db.session.get(Template, template_id) or not recipients:
            abort(400, description="Select a template and at least one recipient")
        users = User.query.filter(User.id.in_(recipients)).all()
        if len(users) != len(recipients):
            abort(400, description="Unknown recipient")
        if campaign is None:
            campaign = Campaign(name=name, template_id=template_id)
            db.session.add(campaign)
            db.session.flush()
        else:
            campaign.name, campaign.template_id = name, template_id
            Delivery.query.filter_by(campaign_id=campaign.id).delete()
        for user in users:
            db.session.add(
                Delivery(campaign_id=campaign.id, user_id=user.id, token=secrets.token_urlsafe(32))
            )
        db.session.commit()
        return campaign

    @app.get("/health")
    def health():
        return {"status": "ready"}

    @app.get("/")
    def dashboard():
        campaigns = Campaign.query.order_by(Campaign.created_at.desc()).all()
        stats = funnel()
        return render_template(
            "dashboard.html", campaigns=campaigns, stats=stats, total_users=User.query.count()
        )

    @app.get("/campaigns")
    def campaigns_list():
        return render_template(
            "campaigns.html",
            campaigns=Campaign.query.order_by(Campaign.created_at.desc()).all(),
            templates=Template.query.all(),
            users=User.query.all(),
        )

    @app.post("/campaigns/new")
    def campaign_new():
        campaign = campaign_form()
        return redirect(url_for("campaign_detail", campaign_id=campaign.id))

    @app.get("/campaigns/<int:campaign_id>")
    def campaign_detail(campaign_id):
        campaign = get_campaign(campaign_id)
        return render_template(
            "campaign_detail.html",
            campaign=campaign,
            stats=funnel(campaign_id),
            by_dept=department_stats(campaign_id),
            users=User.query.all(),
            templates=Template.query.all(),
            selected={d.user_id for d in campaign.deliveries},
        )

    @app.post("/campaigns/<int:campaign_id>/edit")
    def campaign_edit(campaign_id):
        campaign = get_campaign(campaign_id)
        if campaign.status != "draft":
            abort(409, description="Only drafts can be edited")
        campaign_form(campaign)
        return redirect(url_for("campaign_detail", campaign_id=campaign_id))

    @app.post("/campaigns/<int:campaign_id>/launch")
    def campaign_launch(campaign_id):
        campaign = get_campaign(campaign_id)
        if campaign.status != "draft":
            abort(409, description="Campaign has already launched")
        campaign.status, campaign.launched_at = "launched", utcnow()
        db.session.commit()
        deliver(app, campaign)
        flash("Delivery attempted. Review the recipient delivery statuses below.")
        return redirect(url_for("campaign_detail", campaign_id=campaign_id))

    @app.post("/campaigns/<int:campaign_id>/retry")
    def campaign_retry(campaign_id):
        campaign = get_campaign(campaign_id)
        if campaign.status != "launched":
            abort(409)
        deliver(app, campaign)
        return redirect(url_for("campaign_detail", campaign_id=campaign_id))

    @app.post("/campaigns/<int:campaign_id>/complete")
    def campaign_complete(campaign_id):
        campaign = get_campaign(campaign_id)
        if campaign.status != "launched":
            abort(409)
        campaign.status, campaign.completed_at = "completed", utcnow()
        campaign.report_markdown = awareness_report(campaign)
        db.session.commit()
        return redirect(url_for("campaign_detail", campaign_id=campaign_id))

    @app.get("/track/open/<token>.gif")
    def track_open(token):
        log_event(get_delivery(token), "opened")
        return Response(PIXEL, mimetype="image/gif", headers={"Cache-Control": "no-store"})

    @app.get("/track/click/<token>")
    def track_click(token):
        log_event(get_delivery(token), "clicked")
        return redirect(url_for("landing_page", token=token))

    @app.get("/landing/<token>")
    def landing_page(token):
        get_delivery(token)
        return render_template("landing.html", token=token)

    @app.post("/landing/<token>/submit")
    def landing_submit(token):
        delivery = get_delivery(token)
        if set(request.form) - {"csrf_token", "simulate"} or request.form.get("simulate") != "yes":
            abort(400, description="Only a simulated submission is accepted")
        log_event(delivery, "submitted")
        return render_template("awareness.html", reported=False)

    @app.route("/report-phishing/<token>", methods=["GET", "POST"])
    def report_phishing(token):
        delivery = get_delivery(token)
        if request.method == "POST":
            log_event(delivery, "reported")
            return render_template("awareness.html", reported=True)
        return render_template("report_phishing.html", token=token)

    @app.get("/report/<int:campaign_id>")
    def report(campaign_id):
        campaign = get_campaign(campaign_id)
        return Response(
            campaign.report_markdown or awareness_report(campaign),
            mimetype="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="campaign-{campaign_id}.md"'},
        )

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5002)
