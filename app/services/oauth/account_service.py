import re

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.oauth_account import OAuthAccount
from app.models.user import User, UserRole
from app.services.oauth.base import OAuthUserProfile
from app.services.oauth.token_crypto import encrypt_token


class OAuthLinkConflictError(ValueError):
    """Raised when an OAuth identity or provider slot conflicts with an existing link."""


class OAuthAccountNotFoundError(LookupError):
    """Raised when attempting to unlink a provider that is not linked to the user."""


class LastAuthMethodError(ValueError):
    """Raised when unlinking would leave an account with no remaining authentication method."""


def _username_from_profile(profile: OAuthUserProfile) -> str:
    if profile.name:
        base = re.sub(r"[^\w\-.]+", "_", profile.name.strip())[:128]
        if base.strip("_"):
            return base.strip("_")[:128]
    local = profile.email.split("@")[0]
    return local[:128] if local else f"user_{profile.provider_user_id[:32]}"


def find_or_link_oauth_user(
    db: Session,
    settings: Settings,
    *,
    provider: str,
    profile: OAuthUserProfile,
    raw_access_token: str,
) -> tuple[User, str]:
    prov = provider.lower()
    at_enc = encrypt_token(settings, raw_access_token or "")

    acc = (
        db.query(OAuthAccount)
        .filter(
            OAuthAccount.provider == prov,
            OAuthAccount.provider_user_id == profile.provider_user_id,
        )
        .first()
    )
    if acc:
        acc.access_token_encrypted = at_enc
        acc.email = profile.email
        db.commit()
        db.refresh(acc.user)
        return acc.user, "oauth_login"

    user = db.query(User).filter(User.email == profile.email).first()
    if user:
        if db.query(OAuthAccount).filter(OAuthAccount.user_id == user.id, OAuthAccount.provider == prov).first():
            raise ValueError("This account is already linked to another OAuth identity")
        # Never auto-link an OAuth identity to a local account by email alone:
        # the local email was never verified and may belong to a pre-registered
        # attacker account. Explicit linking from an authenticated session is
        # required (not implemented in this increment).
        raise ValueError("Email already registered; sign in to link an OAuth identity explicitly")

    user = User(
        email=profile.email,
        hashed_password=None,
        username=_username_from_profile(profile),
        role=UserRole.user,
        is_active=True,
        oauth_provider=prov,
    )
    db.add(user)
    db.flush()
    db.add(
        OAuthAccount(
            user_id=user.id,
            provider=prov,
            provider_user_id=profile.provider_user_id,
            email=profile.email,
            access_token_encrypted=at_enc,
        ),
    )
    db.commit()
    db.refresh(user)
    return user, "oauth_register"


def link_oauth_account_to_user(
    db: Session,
    settings: Settings,
    *,
    user: User,
    provider: str,
    profile: OAuthUserProfile,
    raw_access_token: str,
) -> tuple[OAuthAccount, bool]:
    """Explicitly link an OAuth identity to an already-locked authenticated user.

    Returns ``(account, created)`` where ``created=False`` indicates an
    idempotent re-link of the same ``(provider, provider_user_id)`` already
    attached to ``user``.
    """
    prov = provider.lower()
    at_enc = encrypt_token(settings, raw_access_token or "")

    existing_remote = (
        db.query(OAuthAccount)
        .filter(
            OAuthAccount.provider == prov,
            OAuthAccount.provider_user_id == profile.provider_user_id,
        )
        .first()
    )
    if existing_remote is not None:
        if existing_remote.user_id != user.id:
            raise OAuthLinkConflictError("OAuth account is already linked to another user")
        existing_remote.access_token_encrypted = at_enc
        existing_remote.email = profile.email
        db.commit()
        return existing_remote, False

    existing_provider = (
        db.query(OAuthAccount)
        .filter(
            OAuthAccount.user_id == user.id,
            OAuthAccount.provider == prov,
        )
        .first()
    )
    if existing_provider is not None:
        raise OAuthLinkConflictError("Provider already linked to this account")

    account = OAuthAccount(
        user_id=user.id,
        provider=prov,
        provider_user_id=profile.provider_user_id,
        email=profile.email,
        access_token_encrypted=at_enc,
    )
    db.add(account)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise OAuthLinkConflictError("OAuth account is already linked") from exc
    return account, True


def unlink_oauth_account_from_user(
    db: Session,
    *,
    user: User,
    provider: str,
) -> None:
    """Remove an OAuth link from an already-locked user while preventing lockout."""
    prov = provider.lower()
    accounts = db.query(OAuthAccount).filter(OAuthAccount.user_id == user.id).all()
    target = next((acc for acc in accounts if acc.provider == prov), None)
    if target is None:
        raise OAuthAccountNotFoundError("OAuth provider is not linked to this account")

    if user.hashed_password is None and len(accounts) < 2:
        raise LastAuthMethodError("Cannot unlink the only authentication method")

    db.delete(target)
    if user.oauth_provider == prov:
        remaining = sorted(acc.provider for acc in accounts if acc.provider != prov)
        user.oauth_provider = remaining[0] if remaining else None
    db.commit()
