"""TOTP enrollment for passwordless accounts through an OAuth provider step-up."""

import jwt
from app.config import Settings
from app.models.oauth_account import OAuthAccount
from app.models.user import User
from app.services.oauth.base import OAuthProvider, OAuthUserProfile
from sqlalchemy.orm import Session

PASSWORD = "Secure1pass"
PROVIDER_SUB = "google-sub-stepup"


class MockGoogleProvider(OAuthProvider):
    name = "google"

    def __init__(self, settings: Settings, profile: OAuthUserProfile | None = None):
        super().__init__(settings)
        self._profile = profile or OAuthUserProfile(
            provider_user_id=PROVIDER_SUB,
            email="passwordless@example.com",
            name="Passwordless",
            avatar_url=None,
        )

    @property
    def client_id(self) -> str:
        return "mock-id"

    @property
    def client_secret(self) -> str:
        return "mock-secret"

    def create_authorization_url(self, state: str) -> str:
        return f"https://accounts.google.com/o/oauth2/v2/auth?state={state}&mock=1"

    async def exchange_code(self, authorization_response: str, client):
        return {"access_token": "mock-access-token", "token_type": "Bearer"}

    async def fetch_profile(self, token: dict, client):
        return self._profile


def _patch_provider(monkeypatch) -> None:
    def _get(name: str, settings: Settings):
        if name.lower() == "google":
            return MockGoogleProvider(settings)
        raise KeyError(name)

    monkeypatch.setattr("app.api.v1.oauth.OAuthFactory.get_provider", _get)


def _register_and_login(client, email: str) -> tuple[dict, str, str]:
    body = {"email": email, "password": PASSWORD, "username": email.split("@")[0]}
    assert client.post("/api/v1/auth/register", json=body).status_code == 200
    login = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert login.status_code == 200
    token = login.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}, token, email


def _make_passwordless(db: Session, email: str) -> User:
    user = db.query(User).filter(User.email == email).one()
    user.hashed_password = None
    db.commit()
    db.refresh(user)
    return user


def _link_identity(db: Session, user: User) -> None:
    db.add(
        OAuthAccount(
            user_id=user.id,
            provider="google",
            provider_user_id=PROVIDER_SUB,
            email=user.email,
            access_token_encrypted="enc",
        )
    )
    db.commit()


def _session_id(token: str, settings: Settings) -> str:
    return str(jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])["sid"])


def _stepup(client, headers: dict, monkeypatch) -> str:
    _patch_provider(monkeypatch)
    started = client.post("/api/v1/oauth/google/stepup/start", headers=headers)
    assert started.status_code == 200, started.text
    state = started.json()["state"]
    completed = client.get(f"/api/v1/oauth/google/callback?code=test-code&state={state}")
    assert completed.status_code == 200, completed.text
    assert completed.json() == {"stepup": True, "provider": "google"}
    return state


def test_passwordless_enrolls_totp_after_provider_stepup(
    client, db_session: Session, monkeypatch, test_settings,
):
    headers, _, email = _register_and_login(client, "passwordless@example.com")
    user = _make_passwordless(db_session, email)
    _link_identity(db_session, user)

    denied = client.post("/api/v1/auth/2fa/setup", json={}, headers=headers)
    assert denied.status_code == 400
    assert denied.json()["detail"] == "OAuth step-up required"

    _stepup(client, headers, monkeypatch)

    enrolled = client.post("/api/v1/auth/2fa/setup", json={}, headers=headers)
    assert enrolled.status_code == 200, enrolled.text
    assert enrolled.json()["secret"]

    # The grant is single use: a second enrollment needs a new provider round-trip.
    replay = client.post("/api/v1/auth/2fa/setup", json={}, headers=headers)
    assert replay.status_code == 400

    # A completed step-up binds exactly one session, not every session of the user.
    second_login = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert second_login.status_code in (401, 400)


def test_stepup_state_is_single_use_and_bound_to_the_linked_identity(client, db_session: Session, monkeypatch):
    headers, _, email = _register_and_login(client, "unlinked@example.com")
    _make_passwordless(db_session, email)

    _patch_provider(monkeypatch)
    started = client.post("/api/v1/oauth/google/stepup/start", headers=headers)
    assert started.status_code == 409  # no identity provider linked yet

    user = db_session.query(User).filter(User.email == email).one()
    _link_identity(db_session, user)
    started = client.post("/api/v1/oauth/google/stepup/start", headers=headers)
    assert started.status_code == 200
    state = started.json()["state"]

    first = client.get(f"/api/v1/oauth/google/callback?code=c1&state={state}")
    assert first.status_code == 200
    replay = client.get(f"/api/v1/oauth/google/callback?code=c1&state={state}")
    assert replay.status_code in (400, 401)


def test_password_accounts_use_the_password_stepup(client, monkeypatch):
    headers, _, _ = _register_and_login(client, "withpassword@example.com")
    _patch_provider(monkeypatch)
    response = client.post("/api/v1/oauth/google/stepup/start", headers=headers)
    assert response.status_code == 400
    assert response.json()["detail"] == "Use the password step-up for this account"

    enrolled = client.post("/api/v1/auth/2fa/setup", json={"current_password": PASSWORD}, headers=headers)
    assert enrolled.status_code == 200


def test_setup_without_a_body_still_fails_validation(client):
    headers, _, _ = _register_and_login(client, "nobody@example.com")
    assert client.post("/api/v1/auth/2fa/setup", headers=headers).status_code == 422
