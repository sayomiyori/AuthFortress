from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app.api.v1.tenants import TenantPermission
from app.config import Settings, get_settings
from app.core.security import get_current_user
from app.db.session import get_db
from app.models.tenant import TenantRole
from app.models.user import User
from app.services import service_account_service, tenant_service
from app.services.jwt_service import create_service_token

router = APIRouter(tags=["service accounts"])

ALLOWED_PERMISSIONS = {permission.value for permission in TenantPermission}


class ServiceAccountCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(strict=True, min_length=1, max_length=128)
    permissions: list[str] = Field(default_factory=lambda: ["tenant.manage"], max_length=8)

    @field_validator("permissions")
    @classmethod
    def known_permissions(cls, value: list[str]) -> list[str]:
        unknown = sorted(set(value) - ALLOWED_PERMISSIONS)
        if unknown or not value:
            raise ValueError("Unknown or empty permissions")
        return sorted(set(value))


class ServiceAccountView(BaseModel):
    id: UUID
    tenant_id: UUID
    name: str
    permissions: list[str]
    is_active: bool
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None

    @classmethod
    def of(cls, account) -> "ServiceAccountView":
        return cls(
            id=account.id, tenant_id=account.tenant_id, name=account.name,
            permissions=list(account.permissions), is_active=account.is_active,
            created_at=account.created_at, last_used_at=account.last_used_at,
            revoked_at=account.revoked_at,
        )


class ServiceAccountCreated(ServiceAccountView):
    # Returned exactly once; never stored in plaintext and never listed again.
    client_id: str
    client_secret: str


class ServiceTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_id: str = Field(min_length=1, max_length=64)
    client_secret: str = Field(min_length=1, max_length=256)


class ServiceTokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


def _require_owner(db: Session, user_id: UUID, tenant_id: UUID) -> None:
    try:
        _, membership = tenant_service.get_tenant_membership(db, user_id, tenant_id)
    except HTTPException:
        raise HTTPException(status_code=404, detail="Tenant not found") from None
    if membership.role != TenantRole.owner:
        raise HTTPException(status_code=403, detail="Owner role required")


@router.post("/tenants/{tenant_id}/service-accounts", response_model=ServiceAccountCreated, status_code=201)
def create_service_account(
    tenant_id: UUID,
    body: ServiceAccountCreate,
    current: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    _require_owner(db, current.id, tenant_id)
    account, secret = service_account_service.create_account(
        db, settings, tenant_id=tenant_id, name=body.name, permissions=body.permissions,
    )
    return ServiceAccountCreated(
        **ServiceAccountView.of(account).model_dump(), client_id=str(account.id), client_secret=secret,
    )


@router.get("/tenants/{tenant_id}/service-accounts", response_model=list[ServiceAccountView])
def list_service_accounts(
    tenant_id: UUID, current: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    _require_owner(db, current.id, tenant_id)
    return [ServiceAccountView.of(account) for account in service_account_service.list_accounts(db, tenant_id)]


@router.delete("/tenants/{tenant_id}/service-accounts/{account_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_service_account(
    tenant_id: UUID, account_id: UUID,
    current: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    _require_owner(db, current.id, tenant_id)
    if service_account_service.revoke_account(db, tenant_id, account_id) is None:
        raise HTTPException(status_code=404, detail="Service account not found")
    return None


@router.post("/auth/service-token", response_model=ServiceTokenResponse)
def issue_service_token(
    body: ServiceTokenRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    account = service_account_service.authenticate(
        db, settings, client_id=body.client_id, secret=body.client_secret,
    )
    if account is None:
        raise HTTPException(status_code=401, detail="Invalid service credentials")
    token = create_service_token(
        settings, account_id=str(account.id), tenant_id=str(account.tenant_id),
        permissions=list(account.permissions),
    )
    return ServiceTokenResponse(access_token=token, expires_in=settings.service_token_expire_minutes * 60)
