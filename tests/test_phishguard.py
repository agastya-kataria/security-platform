import re
import smtplib

import pytest
from conftest import load_module
from models import Campaign, Delivery, Interaction, User, db
from werkzeug.datastructures import MultiDict

pg = load_module("phishguard_app", "3-phishguard/app.py")


@pytest.fixture
def app(tmp_path):
    sent = []
    application = pg.create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only",
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}",
            "MAIL_SENDER": sent.append,
        }
    )
    with application.app_context():
        for i in range(2):
            db.session.add(
                User(name=f"Person {i}", email=f"person{i}@example.test", department="Lab")
            )
        db.session.add(
            pg.Template(name="Test", subject="Exercise", body_preview="Review this request.")
        )
        db.session.commit()
    application.extensions["sent"] = sent
    return application


def csrf(client, page="/campaigns"):
    response = client.get(page)
    assert response.status_code == 200
    return re.search(r'name="csrf_token" value="([^"]+)"', response.text).group(1)


def create(client):
    return client.post(
        "/campaigns/new",
        data=MultiDict(
            [
                ("csrf_token", csrf(client)),
                ("name", "Lab exercise"),
                ("template_id", "1"),
                ("recipients", "1"),
                ("recipients", "2"),
            ]
        ),
    )


def post_action(client, action):
    return client.post(f"/campaigns/1/{action}", data={"csrf_token": csrf(client, "/campaigns/1")})


def test_campaign_lifecycle_unique_events_and_report(app):
    client = app.test_client()
    assert create(client).status_code == 302
    assert post_action(client, "launch").status_code == 302
    assert len(app.extensions["sent"]) == 2
    assert post_action(client, "launch").status_code == 409
    with app.app_context():
        delivery = Delivery.query.order_by(Delivery.id).first()
        token = delivery.token
        assert pg.funnel(1)["sent"] == 2
    for _ in range(2):
        assert client.get(f"/track/open/{token}.gif").status_code == 200
        assert client.get(f"/track/click/{token}").status_code == 302
        assert (
            client.post(
                f"/landing/{token}/submit",
                data={"csrf_token": csrf(client, f"/landing/{token}"), "simulate": "yes"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/report-phishing/{token}",
                data={"csrf_token": csrf(client, f"/report-phishing/{token}")},
            ).status_code
            == 200
        )
    with app.app_context():
        assert Interaction.query.count() == 4
        assert pg.funnel(1)["clicked"] == 1
    assert post_action(client, "complete").status_code == 302
    with app.app_context():
        assert db.session.get(Campaign, 1).report_markdown
    report = client.get("/report/1")
    assert "| clicked | 1 | 50.0% |" in report.text
    assert client.get(f"/track/click/{token}").status_code == 410


def test_delivery_failures_retry_only_unsent(app):
    client = app.test_client()
    create(client)
    accepted = []

    def partial(message):
        if "person1@" in message["To"]:
            raise smtplib.SMTPRecipientsRefused({"person1": (550, "rejected")})
        accepted.append(message)

    app.config["MAIL_SENDER"] = partial
    post_action(client, "launch")
    with app.app_context():
        assert pg.funnel(1)["sent"] == 1
        assert pg.funnel(1)["failed"] == 1
    app.config["MAIL_SENDER"] = accepted.append
    post_action(client, "retry")
    post_action(client, "retry")
    assert len(accepted) == 2
    with app.app_context():
        assert pg.funnel(1)["sent"] == 2


def test_validation_csrf_and_no_password_fields(app):
    client = app.test_client()
    assert client.post("/campaigns/new", data={"name": "x"}).status_code == 400
    assert (
        client.post(
            "/campaigns/new", data={"csrf_token": csrf(client), "name": "x", "template_id": "1"}
        ).status_code
        == 400
    )
    create(client)
    assert client.get("/track/click/unknown").status_code == 404
    with app.app_context():
        token = Delivery.query.first().token
    assert client.get(f"/landing/{token}").status_code == 404  # not delivered
    post_action(client, "launch")
    landing = client.get(f"/landing/{token}")
    assert 'type="password"' not in landing.text
    assert (
        client.post(
            f"/landing/{token}/submit",
            data={
                "csrf_token": csrf(client, f"/landing/{token}"),
                "simulate": "yes",
                "password": "must-not-accept",
            },
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/campaigns/1/edit", data={"csrf_token": csrf(client, "/campaigns/1")}
        ).status_code
        == 409
    )


def test_editing_and_idempotent_seed(app):
    client = app.test_client()
    create(client)
    response = client.post(
        "/campaigns/1/edit",
        data={
            "csrf_token": csrf(client, "/campaigns/1"),
            "name": "Edited exercise",
            "template_id": "1",
            "recipients": "1",
        },
    )
    assert response.status_code == 302
    with app.app_context():
        assert Delivery.query.count() == 1
        assert db.session.get(Campaign, 1).name == "Edited exercise"
    # Import seed helper without importing a second global Flask application.
    seed = load_module("pg_seed", "3-phishguard/seed_data.py")
    seed.seed(app)
    seed.seed(app)
    with app.app_context():
        assert User.query.count() == 14
        assert Campaign.query.count() == 1
