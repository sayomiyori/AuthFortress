import hashlib
import hmac
from uuid import UUID

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from redis import Redis
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.core.metrics import (
    auth_login_total,
    auth_register_total,
    rate_limit_exceeded_total,
    totp_setup_total,
)
from app.core.rate_limiter import sliding_window_allow
from app.core.redis_client import get_redis
from app.core.security import get_current_session_id, get_current_user
from app.db.session import get_db
from app.models.user import User
from app.services import auth_service, email_verification_service, jwt_service, totp_service
from app.services.audit_service import write_audit
from app.services.email_verification_service import (
    EmailVerificationSender,
    InvalidVerificationTokenError,
    SessionEndedError,
    get_email_verification_sender,
)
from app.services.jwt_service import create_temp_2fa_token, decode_temp_2fa_token
from app.services.oauth.token_crypto import decrypt_token, encrypt_token
from app.services.totp_stepup import consume as consume_totp_stepup

router = APIRouter()


def _client_ip(request: Request) -> str:
    if request.client:
        return request.client.host
    return "unknown"


def _login_subject_key(email: str, secret: str) -> str:
    """Keyed hash so Redis keys neither contain nor trivially reveal emails."""
    return hmac.new(
        secret.encode(),
        email.strip().lower().encode(),
        hashlib.sha256,
    ).hexdigest()


def _lock_caller(
    db: Session,
    redis_client: Redis,
    *,
    user_id: UUID,
    session_id: str,
) -> User:
    """Serialize a 2FA state change on the user row, then revalidate the caller.

    A concurrent change may have revoked this session while the request waited
    for the row lock, so authentication is re-established under the lock instead
    of trusting the request-start snapshot.
    """
    locked = auth_service.lock_user_and_verify_session(
        db, redis_client, user_id=user_id, session_id=session_id
    )
    if locked is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has ended")
    return locked


def _enforce_stepup_limit(redis_client: Redis, user: User, *, route: str) -> None:
    """Bound step-up password guesses per user before any bcrypt work."""
    allowed, retry_after = sliding_window_allow(
        redis_client, key=f"rl:twofa:stepup:{user.id}", limit=5, window_seconds=60
    )
    if not allowed:
        rate_limit_exceeded_total.labels(route=route).inc()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many 2FA attempts",
            headers={"Retry-After": str(retry_after)},
        )


def _verify_current_password(user: User, password: str | None) -> bool:
    return auth_service.verify_current_password(user, password)


class RegisterBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1)
    username: str = Field(min_length=1, max_length=128)


class RegisterResponse(BaseModel):
    user_id: str
    email: str


class LoginBody(BaseModel):
    email: EmailStr
    password: str


class Login2FABody(BaseModel):
    temp_token: str
    code: str = Field(min_length=4, max_length=32)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class Login2FAResponse(BaseModel):
    requires_2fa: bool = True
    temp_token: str


class RefreshBody(BaseModel):
    refresh_token: str


class LogoutRefreshBody(BaseModel):
    # ``extra="forbid"`` would report an unknown key in the error's ``loc``, and
    # the shared validation handler keeps ``loc``; a caller that sends the
    # refresh token as an extra *field name* would then get that token echoed in
    # the ``422`` body. Ignoring extras still rejects a malformed or missing
    # ``refresh_token`` value without reflecting unrelated input.
    model_config = ConfigDict(extra="ignore")

    refresh_token: str


class MeResponse(BaseModel):
    id: str
    email: str
    username: str
    role: str


class TwoFASetupResponse(BaseModel):
    secret: str
    qr_code_base64: str
    provisioning_uri: str


class TwoFASetupBody(BaseModel):
    # Passwordless (OAuth-only) accounts pass no password and rely on a provider
    # step-up that the OAuth callback grants to this session.
    current_password: str | None = None


class TwoFAVerifyBody(BaseModel):
    code: str = Field(min_length=6, max_length=8)
    current_password: str


class TwoFAVerifyResponse(BaseModel):
    enabled: bool = True
    backup_codes: list[str]


class TwoFADisableBody(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class EmailVerificationConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=1, max_length=256)


class EmailVerificationStatusResponse(BaseModel):
    status: str


class EmailVerificationConfirmResponse(BaseModel):
    email_verified: bool


@router.get("/me", response_model=MeResponse)
def me(current: User = Depends(get_current_user)):
    return MeResponse(
        id=str(current.id),
        email=current.email,
        username=current.username,
        role=current.role.value,
    )


@router.post("/register", response_model=RegisterResponse)
def register(
    request: Request,
    body: RegisterBody,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    redis_client: Redis = Depends(get_redis),
):
    ip = _client_ip(request)
    key = f"rl:register:{ip}"
    allowed, retry_after = sliding_window_allow(redis_client, key=key, limit=3, window_seconds=60)
    if not allowed:
        rate_limit_exceeded_total.labels(route="register").inc()
        write_audit(
            db,
            action="rate_limit_exceeded",
            ip_address=ip,
            user_agent=request.headers.get("user-agent"),
            details={"route": "register"},
        )
        response.headers["Retry-After"] = str(retry_after)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many registration attempts",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        user = auth_service.register_user(
            db,
            email=body.email,
            password=body.password,
            username=body.username,
        )
    except ValueError as e:
        msg = str(e)
        if "already registered" in msg.lower():
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=msg) from e
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg) from e

    auth_register_total.inc()
    write_audit(
        db,
        action="register",
        user_id=user.id,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
    )
    return RegisterResponse(user_id=str(user.id), email=user.email)


@router.post("/login")
def login(
    request: Request,
    body: LoginBody,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    redis_client: Redis = Depends(get_redis),
    user_agent: str | None = Header(default=None, alias="User-Agent"),
):
    ip = _client_ip(request)
    account_allowed, account_retry = sliding_window_allow(
        redis_client,
        key=f"rl:login:account:{_login_subject_key(body.email, settings.jwt_secret_key)}",
        limit=5,
        window_seconds=60,
    )
    if not account_allowed:
        rate_limit_exceeded_total.labels(route="login_account").inc()
        write_audit(
            db,
            action="rate_limit_exceeded",
            ip_address=ip,
            user_agent=user_agent,
            details={"route": "login_account"},
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts",
            headers={"Retry-After": str(account_retry)},
        )
    # Coarse volume ceiling. It is intentionally far above normal traffic; a
    # sustained 300/min burst can still trip it, but the per-account control above
    # is what prevents one user's five failures from locking every other account.
    allowed, retry_after = sliding_window_allow(
        redis_client, key=f"rl:login:ip:{ip}", limit=300, window_seconds=60
    )
    if not allowed:
        rate_limit_exceeded_total.labels(route="login_ip").inc()
        write_audit(
            db,
            action="rate_limit_exceeded",
            ip_address=ip,
            user_agent=user_agent,
            details={"route": "login_ip"},
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts",
            headers={"Retry-After": str(retry_after)},
        )
    # The root dashboard is a single shared egress; per-account limiting above is
    # the primary control that prevents a global lockout.
    user = auth_service.authenticate_user(db, email=body.email, password=body.password)
    if not user:
        auth_login_total.labels(method="password", status="failed").inc()
        write_audit(
            db,
            action="login_failed",
            ip_address=ip,
            user_agent=user_agent,
            # Keyed, normalized subject: the agent audit view can still group
            # repeated failures without storing the submitted address.
            details={"subject": _login_subject_key(body.email, settings.jwt_secret_key)},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    if settings.require_email_verification and not user.email_verified:
        auth_login_total.labels(method="password", status="failed").inc()
        write_audit(
            db,
            action="login_failed",
            user_id=user.id,
            ip_address=ip,
            user_agent=user_agent,
            details={"reason": "email_not_verified"},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Email verification required")

    if user.totp_enabled:
        temp = create_temp_2fa_token(settings, redis_client, user_id=str(user.id))
        write_audit(
            db,
            action="login_success",
            user_id=user.id,
            ip_address=ip,
            user_agent=user_agent,
            details={"step": "password", "requires_2fa": True},
        )
        return Login2FAResponse(temp_token=temp)

    access, refresh, _ = auth_service.create_session_and_tokens(
        db,
        settings,
        redis_client,
        user=user,
        device_info=user_agent,
        ip=ip,
    )
    auth_login_total.labels(method="password", status="success").inc()
    write_audit(
        db,
        action="login_success",
        user_id=user.id,
        ip_address=ip,
        user_agent=user_agent,
        details={"step": "complete", "method": "password"},
    )
    return TokenResponse(access_token=access, refresh_token=refresh)


@router.post("/login/2fa", response_model=TokenResponse)
def login_2fa(
    request: Request,
    body: Login2FABody,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    redis_client: Redis = Depends(get_redis),
    user_agent: str | None = Header(default=None, alias="User-Agent"),
):
    ip = _client_ip(request)
    try:
        payload = decode_temp_2fa_token(settings, body.temp_token)
    except (jwt.PyJWTError, ValueError) as e:
        auth_login_total.labels(method="2fa", status="failed").inc()
        write_audit(
            db,
            action="login_2fa_failed",
            ip_address=ip,
            user_agent=user_agent,
            details={"reason": "invalid_temp_token"},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired temp token") from e

    from uuid import UUID as UUIDType

    allowed, retry_after = sliding_window_allow(
        redis_client, key=f"rl:twofa:{payload.get('sub')}", limit=5, window_seconds=60
    )
    if not allowed:
        rate_limit_exceeded_total.labels(route="login_2fa").inc()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many 2FA attempts",
            headers={"Retry-After": str(retry_after)},
        )
    challenge_key = f"twofa:challenge:{payload.get('jti')}"
    if not payload.get("jti") or redis_client.get(challenge_key) != payload.get("sub"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid 2FA session")

    user = (
        db.query(User)
        .filter(User.id == UUIDType(str(payload["sub"])))
        # The lock must also refresh a cached instance, or a code consumed by a
        # concurrent request could still look unused.
        .populate_existing()
        .with_for_update()
        .first()
    )
    if not user or not user.is_active or not user.totp_enabled:
        auth_login_total.labels(method="2fa", status="failed").inc()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid 2FA session")

    code = body.code.strip()
    secret_plain = decrypt_token(settings, user.totp_secret_encrypted or "")
    ok_totp = bool(secret_plain) and totp_service.verify_totp(secret_plain, code)
    ok_backup = totp_service.verify_and_consume_backup_code(user, code)
    if not ok_totp and not ok_backup:
        db.commit()
        auth_login_total.labels(method="2fa", status="failed").inc()
        write_audit(
            db,
            action="login_2fa_failed",
            user_id=user.id,
            ip_address=ip,
            user_agent=user_agent,
            details={},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid 2FA code")

    if redis_client.getdel(challenge_key) != payload.get("sub"):
        db.rollback()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid 2FA session")
    code_hash = hashlib.sha256(code.encode()).hexdigest()
    if ok_totp and not redis_client.set(f"twofa:used:{user.id}:{code_hash}", "1", nx=True, ex=120):
        db.rollback()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="2FA code already used")
    if ok_backup:
        # Keep the user-row lock until issuance so a concurrent 2FA state change
        # cannot interleave between consuming the code and creating the session.
        db.flush()

    access, refresh, _ = auth_service.create_session_and_tokens(
        db,
        settings,
        redis_client,
        user=user,
        device_info=user_agent,
        ip=ip,
    )
    auth_login_total.labels(method="2fa", status="success").inc()
    write_audit(
        db,
        action="login_2fa_success",
        user_id=user.id,
        ip_address=ip,
        user_agent=user_agent,
        details={},
    )
    return TokenResponse(access_token=access, refresh_token=refresh)


@router.post("/refresh", response_model=TokenResponse)
def refresh(
    request: Request,
    body: RefreshBody,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    redis_client: Redis = Depends(get_redis),
):
    from uuid import UUID

    payload = None
    try:
        payload = jwt_service.decode_token(settings, body.refresh_token)
    except jwt.PyJWTError:
        pass
    try:
        access, new_refresh = auth_service.refresh_tokens(
            db,
            settings,
            redis_client,
            refresh_token=body.refresh_token,
        )
    except ValueError as e:
        uid = None
        if payload and payload.get("sub"):
            try:
                candidate = UUID(str(payload["sub"]))
            except ValueError:
                candidate = None
            if candidate is not None and db.query(User).filter(User.id == candidate).first():
                uid = candidate
        write_audit(
            db,
            action="token_refresh",
            user_id=uid,
            ip_address=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details={"result": "failed", "error": str(e)},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e)) from e

    uid = UUID(str(payload["sub"])) if payload and payload.get("sub") else None
    write_audit(
        db,
        action="token_refresh",
        user_id=uid,
        ip_address=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        details={"result": "success"},
    )
    return TokenResponse(access_token=access, refresh_token=new_refresh)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    session_id: str = Depends(get_current_session_id),
    db: Session = Depends(get_db),
    redis_client: Redis = Depends(get_redis),
    current: User = Depends(get_current_user),
):
    # The public contract is unchanged: a valid Bearer access token is
    # required, and request bodies are ignored exactly as before.
    auth_service.logout_session(db, redis_client, session_id=session_id)
    write_audit(
        db,
        action="logout",
        user_id=current.id,
        ip_address=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        details={"session_id": session_id},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/logout/refresh", status_code=status.HTTP_204_NO_CONTENT)
def logout_with_refresh(
    request: Request,
    body: LogoutRefreshBody,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    redis_client: Redis = Depends(get_redis),
):
    """Revoke the one session named by an optional refresh credential.

    This endpoint is separate from ``POST /logout`` so the original route keeps
    its exact bearer-only, body-agnostic contract. The JSON body must carry a
    ``refresh_token``; a missing body, non-object body, malformed JSON or
    malformed/missing field returns ``422`` before any token is examined.

    A correctly signed, unexpired refresh JWT revokes the session named by its
    own ``sid`` even if the token was already rotated away, which lets a client
    whose access token expired still end its session. The token never
    authenticates, and ``session.user_id`` must equal ``sub``, so it can never
    revoke a session belonging to another account. Revocation is idempotent and
    the database row is authoritative; Redis eviction is best-effort.
    """
    try:
        user_id, session_id = auth_service.logout_session_with_refresh_token(
            db,
            settings,
            redis_client,
            refresh_token=body.refresh_token,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        ) from exc

    write_audit(
        db,
        action="logout",
        user_id=user_id,
        ip_address=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        details={"session_id": session_id},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/2fa/setup", response_model=TwoFASetupResponse)
def twofa_setup(
    request: Request,
    body: TwoFASetupBody,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current: User = Depends(get_current_user),
    current_session_id: str = Depends(get_current_session_id),
    redis_client: Redis = Depends(get_redis),
):
    _enforce_stepup_limit(redis_client, current, route="twofa_setup")
    current = _lock_caller(
        db, redis_client, user_id=current.id, session_id=current_session_id
    )
    stepup_method = "password"
    authorized = _verify_current_password(current, body.current_password)
    if not authorized and current.hashed_password is None:
        stepup_method = "oauth_stepup"
        authorized = consume_totp_stepup(redis_client, current.id, current_session_id)
    if not authorized:
        write_audit(
            db,
            action="2fa_setup",
            user_id=current.id,
            ip_address=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details={"result": "denied", "method": stepup_method},
        )
        detail = ("OAuth step-up required" if current.hashed_password is None
                  else "Invalid current password")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)
    if current.totp_enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Disable existing 2FA before setup")
    secret = totp_service.generate_totp_secret()
    current.totp_secret_encrypted = encrypt_token(settings, secret)
    current.totp_enabled = False
    current.backup_codes_hashed = None
    db.commit()
    totp_setup_total.labels(status="started").inc()
    write_audit(
        db,
        action="2fa_setup",
        user_id=current.id,
        ip_address=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        details={"step": "secret_generated"},
    )
    return TwoFASetupResponse(
        secret=secret,
        qr_code_base64=totp_service.qr_code_base64(secret, current.email),
        provisioning_uri=totp_service.provisioning_uri(secret, current.email),
    )


@router.post("/2fa/verify", response_model=TwoFAVerifyResponse)
def twofa_verify(
    request: Request,
    body: TwoFAVerifyBody,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current: User = Depends(get_current_user),
    current_session_id: str = Depends(get_current_session_id),
    redis_client: Redis = Depends(get_redis),
):
    _enforce_stepup_limit(redis_client, current, route="twofa_verify")
    current = _lock_caller(
        db, redis_client, user_id=current.id, session_id=current_session_id
    )
    if not _verify_current_password(current, body.current_password):
        write_audit(
            db,
            action="2fa_verify",
            user_id=current.id,
            ip_address=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details={"result": "invalid_password"},
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid current password")
    if current.totp_enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="2FA is already enabled")
    secret_plain = decrypt_token(settings, current.totp_secret_encrypted or "")
    if not secret_plain or not totp_service.verify_totp(secret_plain, body.code):
        totp_setup_total.labels(status="failed").inc()
        write_audit(
            db,
            action="2fa_verify",
            user_id=current.id,
            ip_address=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details={"result": "invalid_code"},
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code")

    plain_codes = totp_service.generate_backup_codes(10)
    current.backup_codes_hashed = [totp_service.hash_backup_code(c) for c in plain_codes]
    current.totp_enabled = True
    # Enabling 2FA must not leave a session issued before enrolment alive.
    revoked = auth_service.revoke_user_sessions(
        db,
        redis_client,
        user_id=current.id,
        except_session_id=current_session_id,
    )
    totp_setup_total.labels(status="success").inc()
    write_audit(
        db,
        action="2fa_verify",
        user_id=current.id,
        ip_address=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        details={"result": "enabled", "sessions_revoked": revoked},
    )
    return TwoFAVerifyResponse(backup_codes=plain_codes)


@router.post("/2fa/disable", status_code=status.HTTP_204_NO_CONTENT)
def twofa_disable(
    request: Request,
    body: TwoFADisableBody,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current: User = Depends(get_current_user),
    current_session_id: str = Depends(get_current_session_id),
    redis_client: Redis = Depends(get_redis),
):
    allowed, retry_after = sliding_window_allow(
        redis_client, key=f"rl:twofa:{current.id}", limit=5, window_seconds=60
    )
    if not allowed:
        rate_limit_exceeded_total.labels(route="twofa_disable").inc()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many 2FA attempts",
            headers={"Retry-After": str(retry_after)},
        )
    # Reload under the same row lock as login to serialize backup-code consumption.
    current = _lock_caller(
        db, redis_client, user_id=current.id, session_id=current_session_id
    )
    if not current.totp_secret_encrypted:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No 2FA secret to disable")

    secret_plain = decrypt_token(settings, current.totp_secret_encrypted or "")
    code = body.code.strip()
    ok_totp = bool(secret_plain) and totp_service.verify_totp(secret_plain, code)
    ok_backup = totp_service.verify_and_consume_backup_code(current, code)
    if not ok_totp and not ok_backup:
        db.commit()
        write_audit(
            db,
            action="2fa_disable",
            user_id=current.id,
            ip_address=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details={"result": "invalid_code"},
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid code")

    code_hash = hashlib.sha256(code.encode()).hexdigest()
    if ok_totp and not redis_client.set(f"twofa:used:{current.id}:{code_hash}", "1", nx=True, ex=120):
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="2FA code already used")

    current.totp_secret_encrypted = None
    current.totp_enabled = False
    current.backup_codes_hashed = None
    # Disabling 2FA is a downgrade: sessions opened while it was enabled end here.
    revoked = auth_service.revoke_user_sessions(
        db,
        redis_client,
        user_id=current.id,
        except_session_id=current_session_id,
    )
    write_audit(
        db,
        action="2fa_disable",
        user_id=current.id,
        ip_address=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        details={"result": "disabled", "sessions_revoked": revoked},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/verify-email/request",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=EmailVerificationStatusResponse,
)
def request_email_verification_route(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current: User = Depends(get_current_user),
    current_session_id: str = Depends(get_current_session_id),
    redis_client: Redis = Depends(get_redis),
    sender: EmailVerificationSender = Depends(get_email_verification_sender),
):
    allowed, retry_after = sliding_window_allow(
        redis_client,
        key=f"rl:verify_email:request:{current.id}",
        limit=5,
        window_seconds=600,
    )
    if not allowed:
        rate_limit_exceeded_total.labels(route="verify_email_request").inc()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many verification requests",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        locked, sent = email_verification_service.request_email_verification(
            db,
            settings,
            redis_client,
            sender,
            user_id=current.id,
            session_id=current_session_id,
        )
    except SessionEndedError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has ended") from exc

    if not sent:
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "already_verified"},
        )

    write_audit(
        db,
        action="email_verification_requested",
        user_id=locked.id,
        ip_address=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        details={},
    )
    return EmailVerificationStatusResponse(status="sent")


@router.post(
    "/verify-email/confirm",
    response_model=EmailVerificationConfirmResponse,
)
def confirm_email_verification_route(
    request: Request,
    body: EmailVerificationConfirmRequest,
    db: Session = Depends(get_db),
    redis_client: Redis = Depends(get_redis),
):
    ip = _client_ip(request)
    allowed, retry_after = sliding_window_allow(
        redis_client,
        key=f"rl:verify_email:confirm:{ip}",
        limit=10,
        window_seconds=60,
    )
    if not allowed:
        rate_limit_exceeded_total.labels(route="verify_email_confirm").inc()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many verification attempts",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        user = email_verification_service.confirm_email_verification(db, token=body.token)
    except InvalidVerificationTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification token",
        ) from exc

    write_audit(
        db,
        action="email_verified",
        user_id=user.id,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
        details={},
    )
    return EmailVerificationConfirmResponse(email_verified=True)
