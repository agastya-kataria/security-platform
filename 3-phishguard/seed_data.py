"""Idempotently enroll fictional users and templates; never invent interactions."""

from app import create_app
from models import Template, User, db


def seed(app):
    with app.app_context():
        for index, department in enumerate(
            ["Engineering", "Finance", "Operations", "HR", "IT", "Sales"]
        ):
            for offset in range(2):
                identity = index * 2 + offset + 1
                email = f"participant{identity:02}@example.test"
                if not User.query.filter_by(email=email).first():
                    db.session.add(
                        User(
                            name=f"Lab participant {identity:02}",
                            email=email,
                            department=department,
                        )
                    )
        examples = [
            (
                "Account review",
                "Review your account settings",
                "A routine account review is due. Please review your settings.",
            ),
            (
                "Shared document",
                "A document is ready to review",
                "A shared document is ready for your review.",
            ),
            (
                "Benefits reminder",
                "Reminder: benefits selection",
                "Please review your benefits selection before the deadline.",
            ),
        ]
        for name, subject, body in examples:
            if not Template.query.filter_by(name=name).first():
                db.session.add(Template(name=name, subject=subject, body_preview=body))
        db.session.commit()
        print(
            f"{User.query.count()} fictional users, {Template.query.count()} templates; existing campaigns preserved"
        )


if __name__ == "__main__":
    seed(create_app())
