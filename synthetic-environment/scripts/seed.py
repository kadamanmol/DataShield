"""Seed the SYNTHETIC demo organization. Idempotent. Refuses to run in production.

Everything created here is fabricated: the organization is flagged is_synthetic=true at the
data layer, so every API response and (later) every UI view can label it.

Run via `make seed` (inside the backend container) or locally:
    PYTHONPATH=backend python synthetic-environment/scripts/seed.py
"""

import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

from sqlalchemy import create_engine, select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.auth.models import User  # noqa: E402
from app.auth.security import hash_password  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.organizations.models import Membership, Organization  # noqa: E402

DEMO_PASSWORD = "synthetic-demo-password"  # noqa: S105  (fabricated; dev-only)
ORG_ID = uuid.UUID("00000000-0000-4000-8000-000000000001")
USERS = [  # (fixed id suffix, email, name, role)
    ("a1", "owner@synthetic.example", "Synthetic Owner", "owner"),
    ("a2", "analyst@synthetic.example", "Synthetic Analyst", "analyst"),
    ("a3", "viewer@synthetic.example", "Synthetic Viewer", "viewer"),
]


def main() -> None:
    settings = get_settings()
    if settings.is_production:
        sys.exit("Refusing to seed synthetic data in production.")
    engine = create_engine(settings.database_admin_url)  # owner role: seeding is a dev tool
    with Session(engine) as db, db.begin():
        if db.get(Organization, ORG_ID) is None:
            db.add(
                Organization(
                    id=ORG_ID,
                    name="Acme Corp (Synthetic)",
                    slug="acme-synthetic",
                    is_synthetic=True,
                )
            )
            db.flush()
        pw_hash = hash_password(DEMO_PASSWORD)
        for suffix, email, name, role in USERS:
            uid = uuid.UUID(f"00000000-0000-4000-8000-0000000000{suffix}")
            if db.get(User, uid) is None:
                db.add(User(id=uid, email=email, password_hash=pw_hash, full_name=name))
                db.flush()
            exists = db.execute(
                select(Membership.id).where(
                    Membership.organization_id == ORG_ID, Membership.user_id == uid
                )
            ).first()
            if not exists:
                db.add(Membership(organization_id=ORG_ID, user_id=uid, role=role))
    print("Synthetic data ready (all fabricated).")
    for _, email, _, role in USERS:
        print(f"  {role:8} {email}  password: {DEMO_PASSWORD}")


if __name__ == "__main__":
    main()
