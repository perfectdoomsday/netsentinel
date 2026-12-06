"""Create or promote an administrator from a terminal after database migrations."""
import argparse
import getpass

from backend.app.core.database import SessionLocal
from backend.app.core.security import hash_password
from backend.app.models.user import User
from backend.app.repositories.users import get_user_by_email


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a NetSentinel administrator")
    parser.add_argument("--email", required=True, help="Administrator email")
    parser.add_argument("--name", default="NetSentinel Administrator", help="Display name")
    args = parser.parse_args()
    password = getpass.getpass("New password (minimum 12 characters): ")
    if len(password) < 12:
        raise SystemExit("Password must contain at least 12 characters")
    with SessionLocal() as db:
        user = get_user_by_email(db, args.email.lower())
        if user:
            user.role = "Admin"
            user.is_active = True
            user.hashed_password = hash_password(password)
            user.full_name = args.name
        else:
            user = User(
                email=args.email.lower(),
                full_name=args.name,
                hashed_password=hash_password(password),
                role="Admin",
                is_active=True,
            )
            db.add(user)
        db.commit()
    print(f"Administrator account ready: {args.email.lower()}")


if __name__ == "__main__":
    main()
