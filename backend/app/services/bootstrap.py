import logging

from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.security import hash_password
from backend.app.models.user import User
from backend.app.repositories.users import get_user_by_email

logger = logging.getLogger(__name__)


def bootstrap_admin(db: Session) -> None:
    """Create the first admin account once when both bootstrap credentials are configured."""
    email = settings.bootstrap_admin_email
    password = settings.bootstrap_admin_password
    if not email or not password:
        return
    if get_user_by_email(db, email.lower()):
        return
    if len(password.get_secret_value()) < 12:
        logger.error("BOOTSTRAP_ADMIN_PASSWORD must contain at least 12 characters")
        return
    db.add(
        User(
            email=email.lower(),
            full_name="NetSentinel Administrator",
            hashed_password=hash_password(password.get_secret_value()),
            role="Admin",
            is_active=True,
        )
    )
    db.commit()
    logger.warning("Initial administrator account created; remove bootstrap credentials from environment")
