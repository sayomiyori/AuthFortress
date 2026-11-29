import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from redis import Redis
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.email_verification import EmailVerificationToken
from app.models.user import User
from app.services import auth_service


class SessionEndedError(Exception):
    """Raised when the initiating user or session is no longer active under the lock."""


class InvalidVerificationTokenError(ValueError):
    """Raised for any unknown, expired, already-used, or inactive-user verification token."""


class EmailVerificationSender(Protocol):
    """Pluggable delivery boundary for outbound email verification messages."""

    def send_verification(
        self,
        *,
        user_id: UUID,
        email: str,
        token: str,
        expires_at: datetime,
    ) -> None: ...


class NoopEmailVerificationSender:
    """Default delivery boundary: performs no network/SMTP I/O and never logs PII or tokens."""

    def send_verification(
        self,
        *,
        user_id: UUID,
        email: str,
        token: str,
        expires_at: datetime,
    ) -> None:
        return None


_DEFAULT_SENDER = NoopEmailVerificationSender()


def get_email_verification_sender() -> EmailVerificationSender:
    return _DEFAULT_SENDER


def hash_verification_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


def request_email_verification(
    db: Session,
    settings: Settings,
    redis_client: Redis,
    sender: EmailVerificationSender,
    *,
    user_id: UUID,
    session_id: str,
) -> tuple[User, bool]:
    """Create a fresh single-use verification token for the locked caller.

    Returns ``(user, sent)``. When the account is already verified, ``sent`` is
    ``False`` and no token or outbound delivery is created.
    """
    locked = auth_service.lock_user_and_verify_session(
        db, redis_client, user_id=user_id, session_id=session_id
    )
    if locked is None:
        raise SessionEndedError("Session has ended")

    if locked.email_verified:
        return locked, False

    now = datetime.now(UTC)
    prior_tokens = (
        db.query(EmailVerificationToken)
        .filter(
            EmailVerificationToken.user_id == locked.id,
            EmailVerificationToken.used_at.is_(None),
        )
        .all()
    )
    for prior in prior_tokens:
        prior.used_at = now

    raw_token = secrets.token_urlsafe(32)
    expires_at = now + timedelta(minutes=settings.email_verification_token_expire_minutes)
    record = EmailVerificationToken(
        user_id=locked.id,
        token_hash=hash_verification_token(raw_token),
        expires_at=expires_at,
    )
    db.add(record)
    db.commit()

    # Invoke outbound delivery only after commit so the row lock is never held
    # across external I/O and the token is durable before the user can click it.
    sender.send_verification(
        user_id=locked.id,
        email=locked.email,
        token=raw_token,
        expires_at=expires_at,
    )
    return locked, True


def confirm_email_verification(
    db: Session,
    *,
    token: str,
) -> User:
    """Validate and consume a verification token, marking the user's email verified."""
    try:
        token_hash = hash_verification_token(token)
    except UnicodeError as exc:
        raise InvalidVerificationTokenError("Invalid or expired verification token") from exc

    candidate = (
        db.query(EmailVerificationToken)
        .filter(EmailVerificationToken.token_hash == token_hash)
        .first()
    )
    if candidate is None:
        raise InvalidVerificationTokenError("Invalid or expired verification token")

    # Lock users before email_verification_tokens to match request_email_verification
    # and eliminate any AB-BA deadlock between concurrent request and confirm calls.
    user = (
        db.query(User)
        .filter(User.id == candidate.user_id)
        .populate_existing()
        .with_for_update()
        .first()
    )
    record = (
        db.query(EmailVerificationToken)
        .filter(EmailVerificationToken.token_hash == token_hash)
        .populate_existing()
        .with_for_update()
        .first()
    )
    now = datetime.now(UTC)
    if (
        user is None
        or not user.is_active
        or record is None
        or record.used_at is not None
        or _as_utc(record.expires_at) <= now
    ):
        db.rollback()
        raise InvalidVerificationTokenError("Invalid or expired verification token")

    record.used_at = now
    user.email_verified = True
    user.email_verified_at = now
    db.commit()
    return user
