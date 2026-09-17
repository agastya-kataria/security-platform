#!/usr/bin/env python3
"""
Seeds PhishGuard with:
  - 100 simulated users across 6 departments
  - 15 campaigns (using 6 pretext templates of varying difficulty)
  - 2,000+ tracked interactions, simulated with realistic funnel drop-off:
      sent -> opened (~55-75%) -> clicked (~10-30%) -> submitted (~20-45% of clickers)
      a fraction of non-clickers instead "reported" the email
    Rates vary by department (Finance/Exec are modeled as more targeted/susceptible,
    IT/Security as more skeptical) and by template difficulty, so the dashboard shows
    realistic, differentiated results rather than uniform noise.

Usage:
    python3 seed_data.py
"""
import os
import random
import uuid
from datetime import datetime, timedelta

from app import app, db
from models import User, Template, Campaign, Interaction

FIRST = ["James", "Mary", "Liam", "Aoife", "Noah", "Emma", "Oliver", "Sophie", "Sean", "Grace",
         "Conor", "Ciara", "Ryan", "Niamh", "Adam", "Chloe", "Jack", "Ella", "Cian", "Sarah"]
LAST = ["Murphy", "Kelly", "Byrne", "Ryan", "OSullivan", "Walsh", "Smith", "OBrien", "Kennedy", "Doyle"]
DEPARTMENTS = ["Finance", "Engineering", "Sales", "HR", "Executive", "IT/Security"]

# base click-through / submit / report propensity per department (illustrates why
# awareness training is targeted rather than one-size-fits-all)
DEPT_PROFILE = {
    "Finance":      {"open": 0.72, "click": 0.28, "submit": 0.40, "report": 0.10},
    "Executive":    {"open": 0.65, "click": 0.30, "submit": 0.45, "report": 0.08},
    "Sales":        {"open": 0.75, "click": 0.24, "submit": 0.30, "report": 0.12},
    "HR":           {"open": 0.70, "click": 0.20, "submit": 0.25, "report": 0.15},
    "Engineering":  {"open": 0.58, "click": 0.12, "submit": 0.20, "report": 0.25},
    "IT/Security":  {"open": 0.55, "click": 0.06, "submit": 0.10, "report": 0.45},
}

DIFFICULTY_MULT = {"easy": 1.3, "medium": 1.0, "hard": 0.7}  # hard pretexts fool people MORE

TEMPLATES = [
    ("IT Password Reset", "Action required: reset your password within 24 hours", "easy",
     "Your password will expire soon. Click below to reset it before you're locked out."),
    ("CEO Urgent Wire Request", "Quick favor - are you at your desk?", "hard",
     "Hi, I need you to process an urgent wire transfer before my flight. Can't talk, reply here."),
    ("Shared Document", "A document has been shared with you", "medium",
     "Your colleague shared 'Q3_Budget_Final.xlsx' with you via SharePoint. View it here."),
    ("Package Delivery Failed", "Delivery attempt failed - reschedule now", "easy",
     "We attempted to deliver your package but no one was available. Reschedule delivery here."),
    ("Benefits Enrollment", "HR: Open enrollment closes Friday", "medium",
     "Open enrollment for benefits closes this Friday. Confirm your selections before the deadline."),
    ("Security Alert - New Login", "New sign-in to your account detected", "hard",
     "We detected a sign-in from a new device. If this wasn't you, secure your account immediately."),
]

def make_users(n=100):
    used_emails = set()
    users = []
    for i in range(n):
        first, last = random.choice(FIRST), random.choice(LAST)
        dept = random.choice(DEPARTMENTS)
        email = f"{first.lower()}.{last.lower()}{i}@corp-demo.local"
        users.append(User(name=f"{first} {last}", email=email, department=dept))
    db.session.add_all(users)
    db.session.commit()
    return users

def make_templates():
    templates = [Template(name=n, subject=s, difficulty=d, body_preview=b)
                 for n, s, d, b in TEMPLATES]
    db.session.add_all(templates)
    db.session.commit()
    return templates

def simulate_campaign(campaign, users, days_ago):
    launched_at = datetime.utcnow() - timedelta(days=days_ago)
    campaign.status = "launched"
    campaign.launched_at = launched_at
    mult = DIFFICULTY_MULT.get(campaign.template.difficulty, 1.0)

    total = 0
    for u in users:
        profile = DEPT_PROFILE[u.department]
        token = uuid.uuid4().hex
        t = launched_at

        db.session.add(Interaction(campaign_id=campaign.id, user_id=u.id, event_type="sent",
                                    token=token, timestamp=t))
        total += 1

        opened = random.random() < profile["open"]
        if not opened:
            continue
        t += timedelta(minutes=random.randint(1, 120))
        db.session.add(Interaction(campaign_id=campaign.id, user_id=u.id, event_type="opened",
                                    token=token, timestamp=t))
        total += 1

        clicked = random.random() < min(profile["click"] * mult, 0.9)
        if clicked:
            t += timedelta(minutes=random.randint(1, 30))
            db.session.add(Interaction(campaign_id=campaign.id, user_id=u.id, event_type="clicked",
                                        token=token, timestamp=t))
            total += 1

            submitted = random.random() < profile["submit"]
            if submitted:
                t += timedelta(minutes=random.randint(1, 5))
                db.session.add(Interaction(campaign_id=campaign.id, user_id=u.id, event_type="submitted",
                                            token=token, timestamp=t))
                total += 1
        else:
            reported = random.random() < profile["report"]
            if reported:
                t += timedelta(minutes=random.randint(1, 60))
                db.session.add(Interaction(campaign_id=campaign.id, user_id=u.id, event_type="reported",
                                            token=token, timestamp=t))
                total += 1
    db.session.commit()
    return total

def main():
    random.seed(11)
    db_path = os.path.join(os.path.dirname(__file__), "data", "phishguard.db")
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    if os.path.exists(db_path):
        os.remove(db_path)

    with app.app_context():
        db.create_all()
        users = make_users(100)
        templates = make_templates()

        total_interactions = 0
        for i in range(15):
            tmpl = templates[i % len(templates)]
            campaign = Campaign(name=f"{tmpl.name} — Wave {i // len(templates) + 1}", template_id=tmpl.id)
            db.session.add(campaign)
            db.session.commit()
            total_interactions += simulate_campaign(campaign, users, days_ago=(15 - i) * 6)

        print(f"Seeded: {len(users)} users, 15 campaigns, {len(templates)} templates, "
              f"{total_interactions} tracked interactions")

if __name__ == "__main__":
    main()
