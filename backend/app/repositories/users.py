from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.user import User


def get_user_by_email(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email.lower()))


def get_user_by_id(db: Session, user_id: int) -> User | None:
    return db.get(User, user_id)


def list_users(db: Session, limit: int, offset: int) -> tuple[list[User], int]:
    from sqlalchemy import func

    total = db.scalar(select(func.count()).select_from(User)) or 0
    users = list(db.scalars(select(User).order_by(User.created_at.desc()).limit(limit).offset(offset)))
    return users, total
