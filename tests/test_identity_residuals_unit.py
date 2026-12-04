"""Pure unit tests for P2 item 4: Email Verification & Explicit OAuth Linking.

Runs without Docker/PostgreSQL/Redis via ``pytest --noconftest tests/test_identity_residuals_unit.py``.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import operator
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.sql import operators as sa_operators
from sqlalchemy.sql.elements import BinaryExpression

SECRET = "unit-test-secret-key-with-enough-unique-characters-123"
# Ensure standalone ``pytest --noconftest`` runs without requiring an external .env JWT secret.
os.environ.setdefault("JWT_SECRET_KEY", SECRET)

from app.config import Settings, get_settings  # noqa: E402
from app.core.redis_client import get_redis  # noqa: E402
from app.db.session import get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.middleware.audit import AuditMiddleware  # noqa: E402
from app.models.audit import AuditLog  # noqa: E402
from app.models.email_verification import EmailVerificationToken  # noqa: E402
from app.models.oauth_account import OAuthAccount  # noqa: E402
from app.models.session import UserSession  # noqa: E402
from app.models.user import User, UserRole  # noqa: E402
from app.services import jwt_service  # noqa: E402
from app.services.email_verification_service import (  # noqa: E402
    NoopEmailVerificationSender,
    get_email_verification_sender,
)
from app.services.oauth.base import OAuthProvider, OAuthUserProfile  # noqa: E402
from app.services.oauth.token_crypto import decrypt_token  # noqa: E402
from app.services.password import hash_password  # noqa: E402


def _make_settings(*, require_email_verification: bool = False) -> Settings:
    return Settings(
        _env_file=None,
        JWT_SECRET_KEY=SECRET,
        GOOGLE_CLIENT_ID="google-id",
        GOOGLE_CLIENT_SECRET="google-secret",
        GITHUB_CLIENT_ID="github-id",
        GITHUB_CLIENT_SECRET="github-secret",
        YANDEX_CLIENT_ID="yandex-id",
        YANDEX_CLIENT_SECRET="yandex-secret",
        OAUTH_REDIRECT_BASE_URL="http://localhost:28080",
        require_email_verification=require_email_verification,
        email_verification_token_expire_minutes=30,
    )


class FakeRedis:
    """In-memory Redis double supporting sessions, OAuth state, and sliding-window rate limits."""

    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.zsets: dict[str, list[tuple[float, str]]] = {}

    def exists(self, key: str) -> int:
        return 1 if key in self.kv else 0

    def get(self, key: str) -> str | None:
        return self.kv.get(key)

    def getdel(self, key: str) -> str | None:
        self.ttls.pop(key, None)
        return self.kv.pop(key, None)

    def set(self, key: str, value: str, *, nx: bool = False, ex: int | None = None) -> bool:
        if nx and key in self.kv:
            return False
        self.kv[key] = value
        if ex is not None:
            self.ttls[key] = ex
        return True

    def setex(self, key: str, ttl: int, value: str) -> bool:
        self.kv[key] = value
        self.ttls[key] = ttl
        return True

    def delete(self, key: str) -> int:
        self.ttls.pop(key, None)
        return 1 if self.kv.pop(key, None) is not None else 0

    def eval(self, _script: str, _numkeys: int, key: str, now_s: str, window_s: str, limit_s: str, member: str):
        now = float(now_s)
        window = float(window_s)
        limit = int(limit_s)
        entries = [(ts, m) for ts, m in self.zsets.get(key, []) if ts > now - window]
        if len(entries) >= limit:
            oldest = entries[0][0]
            retry = max(1, int(window - (now - oldest)) + 1)
            self.zsets[key] = entries
            return [0, retry]
        entries.append((now, member))
        self.zsets[key] = entries
        return [1, 0]


def _matches_criterion(obj: Any, criterion: Any) -> bool:
    if not isinstance(criterion, BinaryExpression):
        raise TypeError(f"Unsupported criterion type in FakeDB: {type(criterion)!r}")
    attr = criterion.left.key
    actual = getattr(obj, attr)
    expected = getattr(criterion.right, "value", None)
    op = criterion.operator
    if op in (operator.eq, sa_operators.eq):
        return bool(actual == expected)
    if op in (operator.ne, sa_operators.ne):
        return bool(actual != expected)
    if op is sa_operators.is_:
        return actual is expected
    if op is sa_operators.is_not:
        return actual is not expected
    raise TypeError(f"Unsupported operator in FakeDB: {op!r}")


class FakeQuery:
    def __init__(self, db: FakeDB, model: type[Any]) -> None:
        self._db = db
        self._model = model
        self._criteria: list[Any] = []
        self._for_update = False

    def filter(self, *criteria: Any) -> FakeQuery:
        self._criteria.extend(criteria)
        return self

    def populate_existing(self) -> FakeQuery:
        return self

    def with_for_update(self) -> FakeQuery:
        self._for_update = True
        self._db.for_update_models.append(self._model.__name__)
        if self._db.on_for_update is not None:
            self._db.on_for_update(self._model)
        return self

    def all(self) -> list[Any]:
        rows = list(self._db.tables[self._model])
        return [row for row in rows if all(_matches_criterion(row, c) for c in self._criteria)]

    def first(self) -> Any | None:
        matches = self.all()
        return matches[0] if matches else None


class FakeDB:
    """In-memory ORM session double matching SQLAlchemy filter expressions and row locks."""

    def __init__(self) -> None:
        self.tables: dict[type[Any], list[Any]] = {
            User: [],
            UserSession: [],
            EmailVerificationToken: [],
            OAuthAccount: [],
            AuditLog: [],
        }
        self.for_update_models: list[str] = []
        self.commits = 0
        self.rollbacks = 0
        self.on_for_update: Any = None

    def query(self, model: type[Any]) -> FakeQuery:
        return FakeQuery(self, model)

    def add(self, obj: Any) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid.uuid4()
        if isinstance(obj, User):
            if obj.email_verified is None:
                obj.email_verified = False
            if obj.is_active is None:
                obj.is_active = True
            if obj.totp_enabled is None:
                obj.totp_enabled = False
            if obj.role is None:
                obj.role = UserRole.user
        if isinstance(obj, OAuthAccount):
            owner = next((u for u in self.tables[User] if u.id == obj.user_id), None)
            if owner is not None:
                obj.user = owner
        table = self.tables[type(obj)]
        if obj not in table:
            table.append(obj)

    def delete(self, obj: Any) -> None:
        table = self.tables[type(obj)]
        if obj in table:
            table.remove(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def refresh(self, _obj: Any) -> None:
        return None


class RecordingEmailSender:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []

    def send_verification(
        self,
        *,
        user_id: uuid.UUID,
        email: str,
        token: str,
        expires_at: datetime,
    ) -> None:
        self.sent.append(
            {
                "user_id": user_id,
                "email": email,
                "token": token,
                "expires_at": expires_at,
            }
        )


class StubOAuthProvider(OAuthProvider):
    def __init__(
        self,
        name: str,
        settings: Settings,
        *,
        profile: OAuthUserProfile,
        raw_access_token: str = "provider-secret-access-token",
        on_exchange: Any = None,
    ) -> None:
        super().__init__(settings)
        self.name = name
        self._profile = profile
        self._raw_access_token = raw_access_token
        self._on_exchange = on_exchange

    @property
    def client_id(self) -> str:
        return f"{self.name}-client-id"

    @property
    def client_secret(self) -> str:
        return f"{self.name}-client-secret"

    def create_authorization_url(self, state: str) -> str:
        return f"https://oauth.{self.name}.example/authorize?state={state}"

    async def exchange_code(self, authorization_response: str, client: httpx.AsyncClient) -> dict:
        if self._on_exchange is not None:
            self._on_exchange()
        return {"access_token": self._raw_access_token, "token_type": "Bearer"}

    async def fetch_profile(self, token: dict, client: httpx.AsyncClient) -> OAuthUserProfile:
        return self._profile


def _seed_user_and_session(
    db: FakeDB,
    redis: FakeRedis,
    settings: Settings,
    *,
    email: str = "alice@example.com",
    password: str | None = "Secure1pass",
    email_verified: bool = False,
    is_active: bool = True,
    oauth_provider: str | None = None,
) -> tuple[User, UserSession, dict[str, str]]:
    user = User(
        id=uuid.uuid4(),
        email=email,
        hashed_password=hash_password(password) if password is not None else None,
        username=email.split("@")[0],
        role=UserRole.user,
        is_active=is_active,
        email_verified=email_verified,
        email_verified_at=datetime.now(UTC) if email_verified else None,
        totp_enabled=False,
        oauth_provider=oauth_provider,
    )
    db.add(user)
    session = UserSession(
        id=uuid.uuid4(),
        user_id=user.id,
        refresh_token_hash="refresh-hash",
        expires_at=datetime.now(UTC) + timedelta(days=7),
        revoked_at=None,
    )
    db.add(session)
    redis.setex(f"session:{session.id}", 3600, "1")
    access_token = jwt_service.create_access_token(
        settings,
        user_id=str(user.id),
        email=user.email,
        role=user.role.value,
        session_id=str(session.id),
    )
    return user, session, {"Authorization": f"Bearer {access_token}"}


@pytest.fixture
def env(monkeypatch):
    db = FakeDB()
    redis = FakeRedis()
    settings = _make_settings()
    sender = RecordingEmailSender()

    # Prevent transport-level AuditMiddleware from opening a real PostgreSQL connection.
    monkeypatch.setattr(AuditMiddleware, "_write_audit", staticmethod(lambda _req, _code: None))

    def _configure(new_settings: Settings) -> None:
        nonlocal settings
        settings = new_settings
        app.dependency_overrides[get_settings] = lambda: settings

    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_redis] = lambda: redis
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_email_verification_sender] = lambda: sender

    with TestClient(app) as client:
        yield SimpleNamespace(
            client=client,
            db=db,
            redis=redis,
            sender=sender,
            get_settings=lambda: settings,
            set_settings=_configure,
        )

    app.dependency_overrides.clear()


def _assert_no_pii_or_secrets_in_audits(db: FakeDB, forbidden: list[str]) -> None:
    serialized = json.dumps(
        [
            {"action": row.action, "details": row.details}
            for row in db.tables[AuditLog]
        ]
    )
    for secret in forbidden:
        assert secret not in serialized, f"Found forbidden value {secret!r} in audit logs: {serialized}"


# ---------------------------------------------------------------------------
# Part A: Email Verification
# ---------------------------------------------------------------------------


def test_config_email_verification_defaults_and_env(monkeypatch):
    monkeypatch.delenv("REQUIRE_EMAIL_VERIFICATION", raising=False)
    monkeypatch.delenv("EMAIL_VERIFICATION_TOKEN_EXPIRE_MINUTES", raising=False)
    default_settings = Settings(_env_file=None, JWT_SECRET_KEY=SECRET)
    assert default_settings.require_email_verification is False
    assert default_settings.email_verification_token_expire_minutes == 30

    monkeypatch.setenv("REQUIRE_EMAIL_VERIFICATION", "true")
    monkeypatch.setenv("EMAIL_VERIFICATION_TOKEN_EXPIRE_MINUTES", "15")
    custom_settings = Settings(_env_file=None, JWT_SECRET_KEY=SECRET)
    assert custom_settings.require_email_verification is True
    assert custom_settings.email_verification_token_expire_minutes == 15


def test_noop_sender_performs_no_network_and_logs_nothing(caplog):
    sender = NoopEmailVerificationSender()
    with caplog.at_level(logging.DEBUG):
        result = sender.send_verification(
            user_id=uuid.uuid4(),
            email="private-user@example.com",
            token="raw-secret-verification-token",
            expires_at=datetime.now(UTC) + timedelta(minutes=30),
        )
    assert result is None
    assert caplog.records == []


def test_verify_email_request_and_confirm_happy_path(env):
    user, _, headers = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="verify-happy@example.com"
    )

    resp = env.client.post("/api/v1/auth/verify-email/request", headers=headers)
    assert resp.status_code == 202
    assert resp.json() == {"status": "sent"}
    assert len(env.sender.sent) == 1
    raw_token = env.sender.sent[0]["token"]
    assert raw_token not in resp.text
    assert user.email not in resp.text

    stored = env.db.tables[EmailVerificationToken]
    assert len(stored) == 1
    assert stored[0].token_hash == hashlib.sha256(raw_token.encode()).hexdigest()
    assert stored[0].token_hash != raw_token
    assert stored[0].used_at is None
    assert "User" in env.db.for_update_models

    confirm = env.client.post("/api/v1/auth/verify-email/confirm", json={"token": raw_token})
    assert confirm.status_code == 200
    assert confirm.json() == {"email_verified": True}
    assert user.email_verified is True
    assert user.email_verified_at is not None
    assert stored[0].used_at is not None

    actions = [row.action for row in env.db.tables[AuditLog]]
    assert actions == ["email_verification_requested", "email_verified"]
    _assert_no_pii_or_secrets_in_audits(env.db, [user.email, raw_token])


def test_verify_email_request_already_verified_returns_safe_200_without_token(env):
    _, _, headers = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email_verified=True
    )
    resp = env.client.post("/api/v1/auth/verify-email/request", headers=headers)
    assert resp.status_code == 200
    assert resp.json() == {"status": "already_verified"}
    assert env.db.tables[EmailVerificationToken] == []
    assert env.sender.sent == []


def test_verify_email_request_invalidates_prior_unused_tokens(env):
    _, _, headers = _seed_user_and_session(env.db, env.redis, env.get_settings())
    assert env.client.post("/api/v1/auth/verify-email/request", headers=headers).status_code == 202
    first_token = env.sender.sent[0]["token"]
    assert env.client.post("/api/v1/auth/verify-email/request", headers=headers).status_code == 202
    second_token = env.sender.sent[1]["token"]
    assert first_token != second_token

    # First token was invalidated when the second was issued.
    old_resp = env.client.post("/api/v1/auth/verify-email/confirm", json={"token": first_token})
    assert old_resp.status_code == 400
    assert old_resp.json()["detail"] == "Invalid or expired verification token"

    new_resp = env.client.post("/api/v1/auth/verify-email/confirm", json={"token": second_token})
    assert new_resp.status_code == 200
    assert new_resp.json() == {"email_verified": True}


def test_verify_email_confirm_rejects_invalid_expired_used_inactive_and_extra_fields(env):
    user, _, headers = _seed_user_and_session(env.db, env.redis, env.get_settings())

    # Unknown token -> generic 400
    unknown = env.client.post("/api/v1/auth/verify-email/confirm", json={"token": "not-a-real-token"})
    assert unknown.status_code == 400
    assert unknown.json()["detail"] == "Invalid or expired verification token"

    # Extra field -> 422 without echoing token
    extra = env.client.post(
        "/api/v1/auth/verify-email/confirm",
        json={"token": "secret-token-should-not-echo", "unexpected": "x"},
    )
    assert extra.status_code == 422
    assert "secret-token-should-not-echo" not in extra.text

    # Expired token -> generic 400
    assert env.client.post("/api/v1/auth/verify-email/request", headers=headers).status_code == 202
    expired_token = env.sender.sent[0]["token"]
    env.db.tables[EmailVerificationToken][0].expires_at = datetime.now(UTC) - timedelta(seconds=1)
    expired_resp = env.client.post("/api/v1/auth/verify-email/confirm", json={"token": expired_token})
    assert expired_resp.status_code == 400
    assert expired_resp.json()["detail"] == "Invalid or expired verification token"
    assert user.email_verified is False

    # Inactive user -> generic 400
    assert env.client.post("/api/v1/auth/verify-email/request", headers=headers).status_code == 202
    inactive_token = env.sender.sent[1]["token"]
    user.is_active = False
    inactive_resp = env.client.post("/api/v1/auth/verify-email/confirm", json={"token": inactive_token})
    assert inactive_resp.status_code == 400
    assert inactive_resp.json()["detail"] == "Invalid or expired verification token"
    assert user.email_verified is False

    # Reactivate, confirm once, then replay -> generic 400
    user.is_active = True
    ok = env.client.post("/api/v1/auth/verify-email/confirm", json={"token": inactive_token})
    assert ok.status_code == 200
    replay = env.client.post("/api/v1/auth/verify-email/confirm", json={"token": inactive_token})
    assert replay.status_code == 400
    assert replay.json()["detail"] == "Invalid or expired verification token"


def test_verify_email_request_rate_limit_and_session_revocation_under_lock(env):
    _, session, headers = _seed_user_and_session(env.db, env.redis, env.get_settings())
    for _ in range(5):
        r = env.client.post("/api/v1/auth/verify-email/request", headers=headers)
        assert r.status_code == 202

    blocked = env.client.post("/api/v1/auth/verify-email/request", headers=headers)
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1

    # New user whose session is revoked right as the row lock is acquired.
    user2, session2, headers2 = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="race@example.com"
    )
    assert session.id != session2.id

    def _revoke_on_lock(model):
        if model is User:
            session2.revoked_at = datetime.now(UTC)

    env.db.on_for_update = _revoke_on_lock
    raced = env.client.post("/api/v1/auth/verify-email/request", headers=headers2)
    assert raced.status_code == 401
    assert raced.json()["detail"] == "Session has ended"
    assert not any(t.user_id == user2.id for t in env.db.tables[EmailVerificationToken])


def test_verify_email_confirm_ip_rate_limit(env):
    for _ in range(10):
        r = env.client.post("/api/v1/auth/verify-email/confirm", json={"token": "bogus-token"})
        assert r.status_code == 400
    blocked = env.client.post("/api/v1/auth/verify-email/confirm", json={"token": "bogus-token"})
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1


def test_login_email_verification_enforcement_toggle(env):
    user, _, headers = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="login-policy@example.com", password="Secure1pass"
    )

    # Default (require_email_verification=False): unverified login succeeds.
    ok_default = env.client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "Secure1pass"},
    )
    assert ok_default.status_code == 200
    assert "access_token" in ok_default.json()

    # Enable enforcement: wrong password still returns 401; valid password returns 403.
    env.set_settings(_make_settings(require_email_verification=True))
    wrong = env.client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "WrongPassword1"},
    )
    assert wrong.status_code == 401

    denied = env.client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "Secure1pass"},
    )
    assert denied.status_code == 403
    assert denied.json()["detail"] == "Email verification required"
    _assert_no_pii_or_secrets_in_audits(env.db, [user.email, "Secure1pass", "WrongPassword1"])

    # Verify email and confirm login now succeeds.
    assert env.client.post("/api/v1/auth/verify-email/request", headers=headers).status_code == 202
    raw_token = env.sender.sent[0]["token"]
    assert env.client.post("/api/v1/auth/verify-email/confirm", json={"token": raw_token}).status_code == 200

    allowed = env.client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "Secure1pass"},
    )
    assert allowed.status_code == 200
    assert "access_token" in allowed.json()


# ---------------------------------------------------------------------------
# Part B: Explicit OAuth Linking & Unlinking
# ---------------------------------------------------------------------------


def _patch_oauth_factory(
    monkeypatch,
    providers: dict[str, OAuthUserProfile],
    *,
    raw_token: str = "provider-secret-access-token",
    on_exchange: Any = None,
) -> None:
    def _get(name: str, settings: Settings) -> OAuthProvider:
        key = name.lower().strip()
        if key not in providers:
            raise KeyError(f"Unknown OAuth provider: {name}")
        return StubOAuthProvider(
            key,
            settings,
            profile=providers[key],
            raw_access_token=raw_token,
            on_exchange=on_exchange,
        )

    monkeypatch.setattr("app.api.v1.oauth.OAuthFactory.get_provider", _get)


def test_unauthenticated_oauth_login_anti_prehijack_still_returns_409(env, monkeypatch):
    _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="victim@example.com", password="Secure1pass"
    )
    _patch_oauth_factory(
        monkeypatch,
        {
            "google": OAuthUserProfile(
                provider_user_id="google-attacker-1",
                email="victim@example.com",
                name="Victim",
                avatar_url=None,
            )
        },
    )
    authz = env.client.get("/api/v1/oauth/google/authorize", follow_redirects=False)
    assert authz.status_code == 302
    login_state = next(k.removeprefix("oauth:state:") for k in env.redis.kv if k.startswith("oauth:state:"))
    cb = env.client.get(f"/api/v1/oauth/google/callback?code=c1&state={login_state}")
    assert cb.status_code == 409
    assert "access_token" not in cb.json()
    assert env.db.tables[OAuthAccount] == []


def test_oauth_link_start_and_callback_happy_path_and_replay_blocked(env, monkeypatch):
    user, session, headers = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="linker@example.com", password="Secure1pass"
    )
    _patch_oauth_factory(
        monkeypatch,
        {
            "google": OAuthUserProfile(
                provider_user_id="google-uid-42",
                email="linker-alt@gmail.com",
                name="Linker",
                avatar_url=None,
            )
        },
        raw_token="oauth-raw-secret-token",
    )

    start = env.client.post(
        "/api/v1/oauth/google/link/start",
        json={"current_password": "Secure1pass"},
        headers=headers,
    )
    assert start.status_code == 200
    body = start.json()
    state = body["state"]
    assert state in body["authorization_url"]
    redis_key = f"oauth_link_state:{state}"
    assert env.redis.ttls[redis_key] == 600
    assert json.loads(env.redis.kv[redis_key]) == {
        "user_id": str(user.id),
        "sid": str(session.id),
        "provider": "google",
    }

    cb = env.client.get(f"/api/v1/oauth/google/callback?code=abc&state={state}")
    assert cb.status_code == 200
    assert cb.json() == {"linked": True, "provider": "google"}
    assert "access_token" not in cb.json()
    assert "refresh_token" not in cb.json()
    assert redis_key not in env.redis.kv

    accounts = env.db.tables[OAuthAccount]
    assert len(accounts) == 1
    assert accounts[0].user_id == user.id
    assert accounts[0].provider == "google"
    assert accounts[0].provider_user_id == "google-uid-42"
    assert accounts[0].access_token_encrypted != "oauth-raw-secret-token"
    assert decrypt_token(env.get_settings(), accounts[0].access_token_encrypted) == "oauth-raw-secret-token"

    # Audit privacy: provider recorded, zero emails/tokens/passwords.
    audits = [row for row in env.db.tables[AuditLog] if row.action == "oauth_linked"]
    assert len(audits) == 1
    assert audits[0].user_id == user.id
    assert audits[0].details == {"provider": "google"}
    _assert_no_pii_or_secrets_in_audits(
        env.db,
        ["linker@example.com", "linker-alt@gmail.com", "Secure1pass", "oauth-raw-secret-token"],
    )

    # Replay of consumed state fails cleanly with 400.
    replay = env.client.get(f"/api/v1/oauth/google/callback?code=abc&state={state}")
    assert replay.status_code == 400


def test_oauth_link_start_stepup_denial_extra_forbid_and_rate_limit_before_bcrypt_and_lock(env, monkeypatch):
    _, _, headers = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="stepup@example.com", password="Secure1pass"
    )
    _patch_oauth_factory(
        monkeypatch,
        {
            "google": OAuthUserProfile(
                provider_user_id="g1", email="g1@example.com", name="G1", avatar_url=None
            )
        },
    )

    # Extra field forbidden and password never echoed in 422.
    extra = env.client.post(
        "/api/v1/oauth/google/link/start",
        json={"current_password": "DoNotEchoPassword1", "extra_field": "x"},
        headers=headers,
    )
    assert extra.status_code == 422
    assert "DoNotEchoPassword1" not in extra.text

    # OAuth-only user (no local password) gets same generic 400 password error.
    _, _, oauth_only_headers = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="oauth-only@example.com", password=None
    )
    no_pw = env.client.post(
        "/api/v1/oauth/google/link/start",
        json={"current_password": "AnyPassword1"},
        headers=oauth_only_headers,
    )
    assert no_pw.status_code == 400
    assert no_pw.json()["detail"] == "Invalid current password"
    assert "AnyPassword1" not in no_pw.text

    # Count bcrypt calls and row-lock calls; 6th attempt must stop at 429 BEFORE both.
    bcrypt_calls = 0
    real_verify = __import__("app.services.auth_service", fromlist=["verify_password"]).verify_password

    def _counting_verify(plain: str, hashed: str) -> bool:
        nonlocal bcrypt_calls
        bcrypt_calls += 1
        return real_verify(plain, hashed)

    monkeypatch.setattr("app.services.auth_service.verify_password", _counting_verify)

    for _ in range(5):
        bad = env.client.post(
            "/api/v1/oauth/google/link/start",
            json={"current_password": "WrongPassword1"},
            headers=headers,
        )
        assert bad.status_code == 400
        assert bad.json()["detail"] == "Invalid current password"
        assert "WrongPassword1" not in bad.text

    assert bcrypt_calls == 5
    locks_before_sixth = len(env.db.for_update_models)
    sixth = env.client.post(
        "/api/v1/oauth/google/link/start",
        json={"current_password": "Secure1pass"},
        headers=headers,
    )
    assert sixth.status_code == 429
    assert int(sixth.headers["Retry-After"]) >= 1
    assert bcrypt_calls == 5
    assert len(env.db.for_update_models) == locks_before_sixth
    _assert_no_pii_or_secrets_in_audits(
        env.db, ["stepup@example.com", "oauth-only@example.com", "WrongPassword1", "AnyPassword1"]
    )


def test_oauth_link_callback_provider_mismatch_and_session_revocation_races(env, monkeypatch):
    user, session, headers = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="race-link@example.com", password="Secure1pass"
    )
    profiles = {
        "google": OAuthUserProfile(provider_user_id="g-race", email="g-race@example.com", name="R", avatar_url=None),
        "github": OAuthUserProfile(provider_user_id="gh-race", email="gh-race@example.com", name="R", avatar_url=None),
    }
    _patch_oauth_factory(monkeypatch, profiles)

    # 1) Provider mismatch: state issued for google, replayed on github callback -> 400 + consumed.
    s1 = env.client.post(
        "/api/v1/oauth/google/link/start", json={"current_password": "Secure1pass"}, headers=headers
    ).json()["state"]
    mismatch = env.client.get(f"/api/v1/oauth/github/callback?code=c&state={s1}")
    assert mismatch.status_code == 400
    assert mismatch.json()["detail"] == "Provider mismatch"
    assert f"oauth_link_state:{s1}" not in env.redis.kv

    # 2) Mid-flight session revocation during provider code exchange -> 401 under row lock.
    s2 = env.client.post(
        "/api/v1/oauth/google/link/start", json={"current_password": "Secure1pass"}, headers=headers
    ).json()["state"]

    def _revoke_mid_flight() -> None:
        session.revoked_at = datetime.now(UTC)
        env.redis.delete(f"session:{session.id}")

    _patch_oauth_factory(monkeypatch, profiles, on_exchange=_revoke_mid_flight)
    raced = env.client.get(f"/api/v1/oauth/google/callback?code=c&state={s2}")
    assert raced.status_code == 401
    assert raced.json()["detail"] == "Session has ended"
    assert env.db.tables[OAuthAccount] == []

    # 3) Redis key absent even if DB row active -> 401 before external call.
    session.revoked_at = None
    env.redis.setex(f"session:{session.id}", 3600, "1")
    s3 = env.client.post(
        "/api/v1/oauth/google/link/start", json={"current_password": "Secure1pass"}, headers=headers
    ).json()["state"]
    env.redis.delete(f"session:{session.id}")
    _patch_oauth_factory(monkeypatch, profiles)
    no_redis = env.client.get(f"/api/v1/oauth/google/callback?code=c&state={s3}")
    assert no_redis.status_code == 401
    assert env.db.tables[OAuthAccount] == []
    assert user.id is not None


def test_oauth_link_callback_conflicts_and_idempotency(env, monkeypatch):
    user_a, _, headers_a = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="a@example.com", password="Secure1pass"
    )
    user_b, _, headers_b = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="b@example.com", password="Secure1pass"
    )
    profile_1 = OAuthUserProfile(
        provider_user_id="google-shared-1", email="g1@example.com", name="One", avatar_url=None
    )
    profile_2 = OAuthUserProfile(
        provider_user_id="google-different-2", email="g2@example.com", name="Two", avatar_url=None
    )

    # Link profile_1 to user_a.
    _patch_oauth_factory(monkeypatch, {"google": profile_1})
    s_a1 = env.client.post(
        "/api/v1/oauth/google/link/start", json={"current_password": "Secure1pass"}, headers=headers_a
    ).json()["state"]
    assert env.client.get(f"/api/v1/oauth/google/callback?code=c&state={s_a1}").status_code == 200

    # Idempotent re-link of same (provider, provider_user_id) to user_a -> 200.
    s_a2 = env.client.post(
        "/api/v1/oauth/google/link/start", json={"current_password": "Secure1pass"}, headers=headers_a
    ).json()["state"]
    idem = env.client.get(f"/api/v1/oauth/google/callback?code=c&state={s_a2}")
    assert idem.status_code == 200
    assert idem.json() == {"linked": True, "provider": "google"}
    assert len(env.db.tables[OAuthAccount]) == 1

    # Cross-user conflict: user_b tries to link profile_1 already owned by user_a -> 409.
    s_b = env.client.post(
        "/api/v1/oauth/google/link/start", json={"current_password": "Secure1pass"}, headers=headers_b
    ).json()["state"]
    cross = env.client.get(f"/api/v1/oauth/google/callback?code=c&state={s_b}")
    assert cross.status_code == 409
    assert cross.json()["detail"] == "OAuth account is already linked to another user"
    assert env.db.tables[OAuthAccount][0].user_id == user_a.id

    # Same-provider different-account conflict for user_a -> 409.
    _patch_oauth_factory(monkeypatch, {"google": profile_2})
    s_a3 = env.client.post(
        "/api/v1/oauth/google/link/start", json={"current_password": "Secure1pass"}, headers=headers_a
    ).json()["state"]
    dup_provider = env.client.get(f"/api/v1/oauth/google/callback?code=c&state={s_a3}")
    assert dup_provider.status_code == 409
    assert dup_provider.json()["detail"] == "Provider already linked to this account"
    assert user_b.id != user_a.id


def test_oauth_unlink_stepup_404_and_last_auth_method_lockout_protection(env):
    # 1) Local-password user with 1 linked OAuth account.
    pw_user, _, pw_headers = _seed_user_and_session(
        env.db, env.redis, env.get_settings(), email="pw@example.com", password="Secure1pass"
    )
    env.db.add(
        OAuthAccount(
            user_id=pw_user.id,
            provider="google",
            provider_user_id="g-pw",
            email="pw@gmail.com",
            access_token_encrypted="enc",
        )
    )

    # Missing or wrong password denied generically with 400.
    no_body = env.client.delete("/api/v1/oauth/google/link", headers=pw_headers)
    assert no_body.status_code == 400
    assert no_body.json()["detail"] == "Invalid current password"

    wrong_pw = env.client.request(
        "DELETE",
        "/api/v1/oauth/google/link",
        json={"current_password": "WrongPassword1"},
        headers=pw_headers,
    )
    assert wrong_pw.status_code == 400
    assert wrong_pw.json()["detail"] == "Invalid current password"

    # Unlinked provider -> 404.
    not_linked = env.client.request(
        "DELETE",
        "/api/v1/oauth/github/link",
        json={"current_password": "Secure1pass"},
        headers=pw_headers,
    )
    assert not_linked.status_code == 404

    # Valid step-up -> unlinks google cleanly (password remains as auth method).
    unlinked = env.client.request(
        "DELETE",
        "/api/v1/oauth/google/link",
        json={"current_password": "Secure1pass"},
        headers=pw_headers,
    )
    assert unlinked.status_code == 200
    assert unlinked.json() == {"unlinked": True, "provider": "google"}
    assert not any(a.user_id == pw_user.id for a in env.db.tables[OAuthAccount])

    # 2) OAuth-only user with 2 linked providers: can unlink first, CANNOT unlink last.
    oauth_user, _, oauth_headers = _seed_user_and_session(
        env.db,
        env.redis,
        env.get_settings(),
        email="oauth2@example.com",
        password=None,
        oauth_provider="google",
    )
    env.db.add(
        OAuthAccount(
            user_id=oauth_user.id,
            provider="google",
            provider_user_id="g-only",
            email="oauth2@gmail.com",
            access_token_encrypted="enc1",
        )
    )
    env.db.add(
        OAuthAccount(
            user_id=oauth_user.id,
            provider="github",
            provider_user_id="gh-only",
            email="oauth2@github.com",
            access_token_encrypted="enc2",
        )
    )

    first_unlink = env.client.delete("/api/v1/oauth/google/link", headers=oauth_headers)
    assert first_unlink.status_code == 200
    assert first_unlink.json() == {"unlinked": True, "provider": "google"}
    assert oauth_user.oauth_provider == "github"

    # Attempting to unlink the last remaining auth method MUST fail with 400.
    last_unlink = env.client.delete("/api/v1/oauth/github/link", headers=oauth_headers)
    assert last_unlink.status_code == 400
    assert last_unlink.json()["detail"] == "Cannot unlink the only authentication method"
    remaining = [a for a in env.db.tables[OAuthAccount] if a.user_id == oauth_user.id]
    assert len(remaining) == 1
    assert remaining[0].provider == "github"

    unlinked_audits = [row for row in env.db.tables[AuditLog] if row.action == "oauth_unlinked"]
    assert len(unlinked_audits) == 2
    assert all(row.details == {"provider": "google"} for row in unlinked_audits)
    _assert_no_pii_or_secrets_in_audits(
        env.db,
        ["pw@example.com", "pw@gmail.com", "oauth2@example.com", "oauth2@gmail.com", "Secure1pass", "WrongPassword1"],
    )


# ---------------------------------------------------------------------------
# Migration 006 sanity
# ---------------------------------------------------------------------------


def test_migration_006_email_verification_structure_and_ops(monkeypatch):
    mig_path = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "db"
        / "migrations"
        / "versions"
        / "006_email_verification.py"
    )
    spec = importlib.util.spec_from_file_location("mig_006", mig_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module.revision == "006_email_verification"
    assert module.down_revision == "005_service_accounts"

    calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    class RecordingOp:
        def __getattr__(self, name: str):
            def _record(*args: Any, **kwargs: Any) -> None:
                calls.append((name, args, kwargs))

            return _record

    monkeypatch.setattr(module, "op", RecordingOp())
    module.upgrade()
    upgrade_ops = [c[0] for c in calls]
    assert upgrade_ops.count("add_column") == 2
    assert "create_table" in upgrade_ops
    assert upgrade_ops.count("create_index") == 2

    calls.clear()
    module.downgrade()
    downgrade_ops = [c[0] for c in calls]
    assert downgrade_ops.count("drop_index") == 2
    assert "drop_table" in downgrade_ops
    assert downgrade_ops.count("drop_column") == 2
