import hashlib
import hmac
import secrets
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.service_account import ServiceAccount

DEFAULT_PERMISSIONS = ["tenant.manage"]


def secret_hmac(settings: Settings, secret: str) -> str:
    """Keyed digest so a database leak cannot be replayed as a credential."""
    return hmac.new(settings.jwt_secret_key.encode(), secret.encode(), hashlib.sha256).hexdigest()


def create_account(
    db: Session, settings: Settings, *, tenant_id: UUID, name: str, permissions: list[str] | None = None,
) -> tuple[ServiceAccount, str]:
    secret = secrets.token_urlsafe(32)
    account = ServiceAccount(
        tenant_id=tenant_id,
        name=name,
        secret_hmac=secret_hmac(settings, secret),
        permissions=list(permissions or DEFAULT_PERMISSIONS),
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account, secret


def list_accounts(db: Session, tenant_id: UUID) -> list[ServiceAccount]:
    return list(db.scalars(
        select(ServiceAccount).where(ServiceAccount.tenant_id == tenant_id).order_by(ServiceAccount.created_at)
    ))


def revoke_account(db: Session, tenant_id: UUID, account_id: UUID) -> ServiceAccount | None:
    account = db.scalar(
        select(ServiceAccount).where(ServiceAccount.id == account_id, ServiceAccount.tenant_id == tenant_id)
    )
    if account is None:
        return None
    account.is_active = False
    account.revoked_at = datetime.now(UTC)
    db.commit()
    return account


def authenticate(db: Session, settings: Settings, *, client_id: str, secret: str) -> ServiceAccount | None:
    try:
        account_id = UUID(client_id)
    except (ValueError, AttributeError, TypeError):
        return None
    account = db.get(ServiceAccount, account_id)
    if account is None or not account.is_active or account.revoked_at is not None:
        return None
    if not hmac.compare_digest(account.secret_hmac, secret_hmac(settings, secret)):
        return None
    account.last_used_at = datetime.now(UTC)
    db.commit()
    return account
