import json
import secrets
from typing import Literal, cast
from urllib.parse import urlencode
from uuid import UUID

import httpx
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, ConfigDict
from redis import Redis
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.core.metrics import auth_login_total, rate_limit_exceeded_total
from app.core.rate_limiter import sliding_window_allow
from app.core.redis_client import get_redis
from app.core.security import get_current_session_id, get_current_user
from app.db.session import get_db
from app.models.oauth_account import OAuthAccount
from app.models.user import User
from app.services import auth_service, jwt_service
from app.services.audit_service import write_audit
from app.services.oauth.account_service import (
    LastAuthMethodError,
    OAuthAccountNotFoundError,
    OAuthLinkConflictError,
    find_or_link_oauth_user,
    link_oauth_account_to_user,
    unlink_oauth_account_from_user,
)
from app.services.oauth.base import OAuthProvider
from app.services.oauth.factory import OAuthFactory
from app.services.totp_stepup import grant as grant_totp_stepup

router = APIRouter()

STATE_TTL_SECONDS = 600
STATE_REDIS_PREFIX = "oauth:state:"
LINK_STATE_REDIS_PREFIX = "oauth_link_state:"
# Step-up for passwordless accounts: a completed provider round-trip binds the
# current session to one TOTP enrollment, single use.
STEPUP_STATE_REDIS_PREFIX = "oauth_stepup_state:"


class OAuthLinkStartBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str


class OAuthLinkStartResponse(BaseModel):
    authorization_url: str
    state: str


class OAuthLinkResultResponse(BaseModel):
    linked: bool = True
    provider: str


class OAuthUnlinkBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str | None = None


class OAuthUnlinkResponse(BaseModel):
    unlinked: bool = True
    provider: str


class OAuthStepupStartResponse(BaseModel):
    authorization_url: str
    state: str


def _enforce_oauth_stepup_limit(redis_client: Redis, user: User, *, route: str) -> None:
    """Bound OAuth link/unlink step-up attempts per user before bcrypt and row locking."""
    allowed, retry_after = sliding_window_allow(
        redis_client,
        key=f"rl:oauth:stepup:{user.id}",
        limit=5,
        window_seconds=60,
    )
    if not allowed:
        rate_limit_exceeded_total.labels(route=route).inc()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many OAuth link attempts",
            headers={"Retry-After": str(retry_after)},
        )


def _lock_caller(
    db: Session,
    redis_client: Redis,
    *,
    user_id: UUID,
    session_id: str,
) -> User:
    locked = auth_service.lock_user_and_verify_session(
        db, redis_client, user_id=user_id, session_id=session_id
    )
    if locked is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has ended")
    return locked


def _provider_dep(provider: str, settings: Settings = Depends(get_settings)) -> OAuthProvider:
    try:
        p = OAuthFactory.get_provider(provider, settings)
    except KeyError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e)) from e
    if not p.configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"OAuth provider '{p.name}' is not configured (missing client id/secret)",
        )
    return p


def _safe_next_url(next_url: str | None, base: str) -> str:
    base = base.rstrip("/")
    if not next_url:
        return f"{base}/"
    if next_url.startswith("/") and not next_url.startswith("//"):
        return f"{base}{next_url}"
    return f"{base}/"


@router.get("/{provider}/authorize")
async def oauth_authorize(
    provider: str,
    request: Request,
    oauth: OAuthProvider = Depends(_provider_dep),
    redis_client: Redis = Depends(get_redis),
    response_mode: Literal["json", "redirect"] = Query("json"),
    next: str | None = Query(default=None, description="Path only, e.g. /app — used with response_mode=redirect"),
):
    state = secrets.token_urlsafe(32)
    payload = json.dumps(
        {
            "provider": oauth.name,
            "response_mode": response_mode,
            "next": next or "",
        },
    )
    redis_client.setex(f"{STATE_REDIS_PREFIX}{state}", STATE_TTL_SECONDS, payload)
    url = oauth.create_authorization_url(state)
    response = RedirectResponse(url=url, status_code=status.HTTP_302_FOUND)
    response.set_cookie(
        "oauth_state", state, max_age=STATE_TTL_SECONDS, httponly=True,
        secure=request.url.scheme == "https", samesite="lax", path="/api/v1/oauth",
    )
    return response


@router.get("/{provider}/callback")
async def oauth_callback(
    provider: str,
    request: Request,
    code: str | None = Query(None),
    state: str | None = Query(None),
    error: str | None = Query(None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    redis_client: Redis = Depends(get_redis),
):
    if error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"OAuth error: {error}")
    if not code or not state:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing code or state")

    try:
        oauth = OAuthFactory.get_provider(provider, settings)
    except KeyError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e)) from e
    if not oauth.configured():
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="OAuth not configured")

    # Explicit authenticated linking uses a dedicated, single-use Redis key
    # consumed atomically via getdel so replay is impossible.
    link_raw = cast(
        str | None,
        redis_client.getdel(f"{LINK_STATE_REDIS_PREFIX}{state}") if state.isascii() else None,
    )
    if link_raw:
        return await _handle_oauth_link_callback(
            request=request,
            oauth=oauth,
            link_raw=link_raw,
            db=db,
            settings=settings,
            redis_client=redis_client,
        )

    stepup_raw = cast(
        str | None,
        redis_client.getdel(f"{STEPUP_STATE_REDIS_PREFIX}{state}") if state.isascii() else None,
    )
    if stepup_raw:
        return await _handle_oauth_stepup_callback(
            request=request,
            oauth=oauth,
            stepup_raw=stepup_raw,
            db=db,
            redis_client=redis_client,
        )

    browser_state = request.cookies.get("oauth_state") or ""
    if not browser_state.isascii() or not state.isascii() or not secrets.compare_digest(browser_state, state):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid OAuth browser state")
    raw = cast(str | None, redis_client.getdel(f"{STATE_REDIS_PREFIX}{state}"))
    if not raw:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired state")

    try:
        meta = json.loads(str(raw))
    except json.JSONDecodeError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Corrupt OAuth state") from None

    if (
        not isinstance(meta, dict)
        or meta.get("response_mode") not in (None, "json", "redirect")
        or not isinstance(meta.get("next", ""), str)
    ):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Corrupt OAuth state")

    if meta.get("provider") != oauth.name:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Provider mismatch")

    authorization_response = str(request.url)
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            token = await oauth.exchange_code(authorization_response, client)
            profile = await oauth.fetch_profile(token, client)
    except httpx.HTTPStatusError as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"OAuth provider HTTP error: {e.response.status_code}",
        ) from e
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="OAuth token exchange failed") from e

    try:
        user, oauth_event = find_or_link_oauth_user(
            db,
            settings,
            provider=oauth.name,
            profile=profile,
            raw_access_token=token.get("access_token") or "",
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e)) from e

    # Linking committed inside find_or_link_oauth_user, so the cached instance can
    # predate a concurrent deactivation or 2FA change. Re-read under the row lock
    # and issue inside the same transaction.
    locked_user = (
        db.query(User)
        .filter(User.id == user.id)
        .populate_existing()
        .with_for_update()
        .first()
    )
    if locked_user is None or not locked_user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is inactive")
    user = locked_user
    if user.totp_enabled:
        challenge_response = JSONResponse({
            "requires_2fa": True,
            "temp_token": jwt_service.create_temp_2fa_token(settings, redis_client, user_id=str(user.id)),
        })
        challenge_response.delete_cookie("oauth_state", path="/api/v1/oauth")
        return challenge_response

    ip = request.client.host if request.client else None
    auth_login_total.labels(method="oauth", status="success").inc()
    access, refresh, _ = auth_service.create_session_and_tokens(
        db,
        settings,
        redis_client,
        user=user,
        device_info=request.headers.get("user-agent"),
        ip=ip,
    )
    # Audit after issuance: write_audit commits, which would release the row lock.
    write_audit(
        db,
        action=oauth_event,
        user_id=user.id,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
        details={"provider": oauth.name},
    )

    mode = meta.get("response_mode") or "json"
    response: Response
    if mode == "redirect":
        target = _safe_next_url(meta.get("next") or None, settings.oauth_redirect_base_url)
        frag = urlencode(
            {
                "access_token": access,
                "refresh_token": refresh,
                "token_type": "bearer",
            },
        )
        response = RedirectResponse(url=f"{target}#{frag}", status_code=status.HTTP_302_FOUND)
        response.delete_cookie("oauth_state", path="/api/v1/oauth")
        return response

    response = JSONResponse(
        {
            "access_token": access,
            "refresh_token": refresh,
            "token_type": "bearer",
        },
    )
    response.delete_cookie("oauth_state", path="/api/v1/oauth")
    return response


async def _handle_oauth_link_callback(
    *,
    request: Request,
    oauth: OAuthProvider,
    link_raw: str,
    db: Session,
    settings: Settings,
    redis_client: Redis,
) -> JSONResponse:
    try:
        state_data = json.loads(str(link_raw))
    except json.JSONDecodeError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Corrupt OAuth state") from None

    if (
        not isinstance(state_data, dict)
        or not isinstance(state_data.get("user_id"), str)
        or not isinstance(state_data.get("sid"), str)
        or not state_data["sid"]
        or not isinstance(state_data.get("provider"), str)
    ):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Corrupt OAuth state")

    if state_data["provider"] != oauth.name:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Provider mismatch")

    try:
        user_uuid = UUID(state_data["user_id"])
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Corrupt OAuth state") from None

    sid = state_data["sid"]

    # Fail fast before external token exchange if the initiating session already ended.
    pre_user = db.query(User).filter(User.id == user_uuid).first()
    if (
        pre_user is None
        or not pre_user.is_active
        or not auth_service.session_is_active(db, redis_client, user_id=user_uuid, session_id=sid)
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has ended")

    authorization_response = str(request.url)
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            token = await oauth.exchange_code(authorization_response, client)
            profile = await oauth.fetch_profile(token, client)
    except httpx.HTTPStatusError as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"OAuth provider HTTP error: {e.response.status_code}",
        ) from e
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="OAuth token exchange failed") from e

    # Re-establish active user and initiating session under the user row lock so
    # a revocation or deactivation during the OAuth round-trip cannot link.
    locked_user = _lock_caller(db, redis_client, user_id=user_uuid, session_id=sid)

    try:
        _, created = link_oauth_account_to_user(
            db,
            settings,
            user=locked_user,
            provider=oauth.name,
            profile=profile,
            raw_access_token=token.get("access_token") or "",
        )
    except OAuthLinkConflictError as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e)) from e

    if created:
        ip = request.client.host if request.client else None
        write_audit(
            db,
            action="oauth_linked",
            user_id=locked_user.id,
            ip_address=ip,
            user_agent=request.headers.get("user-agent"),
            details={"provider": oauth.name},
        )

    return JSONResponse({"linked": True, "provider": oauth.name})


async def _handle_oauth_stepup_callback(
    *,
    request: Request,
    oauth: OAuthProvider,
    stepup_raw: str,
    db: Session,
    redis_client: Redis,
) -> JSONResponse:
    """Bind one TOTP enrollment to the current session after a provider round-trip."""
    try:
        state_data = json.loads(str(stepup_raw))
    except json.JSONDecodeError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Corrupt OAuth state") from None

    if (
        not isinstance(state_data, dict)
        or not isinstance(state_data.get("user_id"), str)
        or not isinstance(state_data.get("sid"), str)
        or not state_data["sid"]
        or not isinstance(state_data.get("provider"), str)
    ):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Corrupt OAuth state")

    if state_data["provider"] != oauth.name:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Provider mismatch")

    try:
        user_uuid = UUID(state_data["user_id"])
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Corrupt OAuth state") from None

    sid = state_data["sid"]
    pre_user = db.query(User).filter(User.id == user_uuid).first()
    if (
        pre_user is None
        or not pre_user.is_active
        or not auth_service.session_is_active(db, redis_client, user_id=user_uuid, session_id=sid)
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has ended")

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            token = await oauth.exchange_code(str(request.url), client)
            profile = await oauth.fetch_profile(token, client)
    except httpx.HTTPStatusError as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"OAuth provider HTTP error: {e.response.status_code}",
        ) from e
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e
    except Exception:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="OAuth token exchange failed") from None

    linked = (
        db.query(OAuthAccount)
        .filter(
            OAuthAccount.user_id == user_uuid,
            OAuthAccount.provider == oauth.name,
            OAuthAccount.provider_user_id == profile.provider_user_id,
        )
        .first()
    )
    if linked is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Identity is not linked to this account",
        )

    grant_totp_stepup(redis_client, user_uuid, sid)
    write_audit(
        db,
        action="2fa_stepup",
        user_id=user_uuid,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        details={"provider": oauth.name, "result": "completed"},
    )
    return JSONResponse({"stepup": True, "provider": oauth.name})


@router.post("/{provider}/stepup/start", response_model=OAuthStepupStartResponse)
def oauth_stepup_start(
    provider: str,
    request: Request,
    oauth: OAuthProvider = Depends(_provider_dep),
    current: User = Depends(get_current_user),
    current_session_id: str = Depends(get_current_session_id),
    db: Session = Depends(get_db),
    redis_client: Redis = Depends(get_redis),
):
    _enforce_oauth_stepup_limit(redis_client, current, route="oauth_stepup_start")
    locked = _lock_caller(db, redis_client, user_id=current.id, session_id=current_session_id)
    if locked.hashed_password is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Use the password step-up for this account",
        )
    if db.query(OAuthAccount).filter(OAuthAccount.user_id == locked.id).first() is None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="No linked identity provider")

    state = secrets.token_urlsafe(32)
    payload = json.dumps(
        {"user_id": str(locked.id), "sid": str(current_session_id), "provider": oauth.name},
    )
    redis_client.setex(f"{STEPUP_STATE_REDIS_PREFIX}{state}", STATE_TTL_SECONDS, payload)
    write_audit(
        db,
        action="2fa_stepup_start",
        user_id=locked.id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        details={"provider": oauth.name},
    )
    return OAuthStepupStartResponse(
        authorization_url=oauth.create_authorization_url(state),
        state=state,
    )


@router.post("/{provider}/link/start", response_model=OAuthLinkStartResponse)
def oauth_link_start(
    provider: str,
    request: Request,
    body: OAuthLinkStartBody,
    oauth: OAuthProvider = Depends(_provider_dep),
    current: User = Depends(get_current_user),
    current_session_id: str = Depends(get_current_session_id),
    db: Session = Depends(get_db),
    redis_client: Redis = Depends(get_redis),
):
    _enforce_oauth_stepup_limit(redis_client, current, route="oauth_link_start")
    locked = _lock_caller(db, redis_client, user_id=current.id, session_id=current_session_id)
    ip = request.client.host if request.client else None
    if not auth_service.verify_current_password(locked, body.current_password):
        write_audit(
            db,
            action="oauth_link_start",
            user_id=locked.id,
            ip_address=ip,
            user_agent=request.headers.get("user-agent"),
            details={"provider": oauth.name, "result": "invalid_password"},
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid current password")

    state = secrets.token_urlsafe(32)
    payload = json.dumps(
        {
            "user_id": str(locked.id),
            "sid": str(current_session_id),
            "provider": oauth.name,
        },
    )
    redis_client.setex(f"{LINK_STATE_REDIS_PREFIX}{state}", STATE_TTL_SECONDS, payload)
    return OAuthLinkStartResponse(
        authorization_url=oauth.create_authorization_url(state),
        state=state,
    )


@router.delete("/{provider}/link", response_model=OAuthUnlinkResponse)
def oauth_unlink(
    provider: str,
    request: Request,
    body: OAuthUnlinkBody | None = Body(default=None),
    current: User = Depends(get_current_user),
    current_session_id: str = Depends(get_current_session_id),
    db: Session = Depends(get_db),
    redis_client: Redis = Depends(get_redis),
):
    prov = (provider or "").lower().strip()
    if prov not in OAuthFactory.provider_names():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Unknown OAuth provider: {provider}")

    _enforce_oauth_stepup_limit(redis_client, current, route="oauth_unlink")
    locked = _lock_caller(db, redis_client, user_id=current.id, session_id=current_session_id)
    ip = request.client.host if request.client else None
    if locked.hashed_password is not None:
        password = body.current_password if body is not None else None
        if not auth_service.verify_current_password(locked, password):
            write_audit(
                db,
                action="oauth_unlink",
                user_id=locked.id,
                ip_address=ip,
                user_agent=request.headers.get("user-agent"),
                details={"provider": prov, "result": "invalid_password"},
            )
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid current password")

    try:
        unlink_oauth_account_from_user(db, user=locked, provider=prov)
    except OAuthAccountNotFoundError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e)) from e
    except LastAuthMethodError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e

    write_audit(
        db,
        action="oauth_unlinked",
        user_id=locked.id,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
        details={"provider": prov},
    )
    return OAuthUnlinkResponse(unlinked=True, provider=prov)
