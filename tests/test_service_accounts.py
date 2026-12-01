"""Tenant-scoped service accounts: issuance, authentication, revocation, scope."""

PASSWORD = "Secure1pass"


def register(client, email: str) -> dict:
    body = {"email": email, "password": PASSWORD, "username": email.split("@")[0]}
    assert client.post("/api/v1/auth/register", json=body).status_code == 200
    token = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def tenant_of(client, headers: dict) -> str:
    response = client.post("/api/v1/tenants", json={"name": "Machine"}, headers=headers)
    assert response.status_code == 201
    return response.json()["id"]


def account_in(client, headers: dict, tenant_id: str, permissions=None) -> dict:
    body = {"name": "relay"}
    if permissions is not None:
        body["permissions"] = permissions
    response = client.post(f"/api/v1/tenants/{tenant_id}/service-accounts", json=body, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


def token_for(client, account: dict) -> str:
    response = client.post("/api/v1/auth/service-token", json={
        "client_id": account["client_id"], "client_secret": account["client_secret"],
    })
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def authorize(client, token: str, tenant_id: str, permission: str = "tenant.manage"):
    return client.post(
        f"/api/v1/tenants/{tenant_id}/authorize",
        json={"permission": permission},
        headers={"Authorization": f"Bearer {token}"},
    )


def test_create_lists_without_secret_and_issues_a_scoped_token(client):
    headers = register(client, "owner-sa@example.com")
    tenant_id = tenant_of(client, headers)
    created = account_in(client, headers, tenant_id)

    assert created["client_id"] == created["id"]
    assert created["client_secret"]
    assert created["permissions"] == ["tenant.manage"]

    listed = client.get(f"/api/v1/tenants/{tenant_id}/service-accounts", headers=headers)
    assert listed.status_code == 200
    entry = listed.json()[0]
    assert "client_secret" not in entry
    assert entry["is_active"] is True

    token = token_for(client, created)
    allowed = authorize(client, token, tenant_id)
    assert allowed.status_code == 200
    body = allowed.json()
    assert body["allowed"] is True
    assert body["user_id"] == created["id"]


def test_wrong_secret_and_unknown_client_are_rejected(client):
    headers = register(client, "owner-bad@example.com")
    tenant_id = tenant_of(client, headers)
    account = account_in(client, headers, tenant_id)

    wrong = client.post("/api/v1/auth/service-token", json={
        "client_id": account["client_id"], "client_secret": "wrong-secret",
    })
    assert wrong.status_code == 401
    unknown = client.post("/api/v1/auth/service-token", json={
        "client_id": "00000000-0000-4000-8000-000000000000", "client_secret": "x",
    })
    assert unknown.status_code == 401


def test_revoked_account_can_no_longer_mint_tokens(client):
    headers = register(client, "owner-revoke@example.com")
    tenant_id = tenant_of(client, headers)
    account = account_in(client, headers, tenant_id)
    token = token_for(client, account)

    revoke = client.delete(
        f"/api/v1/tenants/{tenant_id}/service-accounts/{account['id']}", headers=headers,
    )
    assert revoke.status_code == 204
    assert client.post("/api/v1/auth/service-token", json={
        "client_id": account["client_id"], "client_secret": account["client_secret"],
    }).status_code == 401
    # An already issued token stops working too: the account is re-read on every request.
    assert authorize(client, token, tenant_id).status_code == 401


def test_token_is_scoped_to_its_tenant_and_permissions(client):
    headers = register(client, "owner-scope@example.com")
    tenant_id = tenant_of(client, headers)
    other_tenant = tenant_of(client, headers)
    limited = account_in(client, headers, tenant_id, permissions=["tenant.read"])

    token = token_for(client, limited)
    assert authorize(client, token, tenant_id, "tenant.read").status_code == 200
    assert authorize(client, token, tenant_id, "tenant.manage").status_code == 403
    assert authorize(client, token, other_tenant, "tenant.read").status_code == 404


def test_only_the_owner_can_manage_service_accounts(client):
    owner_headers = register(client, "owner-only@example.com")
    tenant_id = tenant_of(client, owner_headers)
    outsider = register(client, "outsider@example.com")

    denied = client.post(
        f"/api/v1/tenants/{tenant_id}/service-accounts", json={"name": "x"}, headers=outsider,
    )
    assert denied.status_code == 404
    assert client.get(f"/api/v1/tenants/{tenant_id}/service-accounts", headers=outsider).status_code == 404


def test_service_token_can_read_its_own_tenant_only_with_the_read_permission(client):
    headers = register(client, "owner-read@example.com")
    tenant_id = tenant_of(client, headers)
    reader = account_in(client, headers, tenant_id, permissions=["tenant.read"])
    limited = account_in(client, headers, tenant_id, permissions=["ai.read"])

    readable = client.get(
        f"/api/v1/tenants/{tenant_id}", headers={"Authorization": f"Bearer {token_for(client, reader)}"},
    )
    assert readable.status_code == 200
    assert readable.json()["id"] == tenant_id
    assert readable.json()["role"] == "owner"

    denied = client.get(
        f"/api/v1/tenants/{tenant_id}", headers={"Authorization": f"Bearer {token_for(client, limited)}"},
    )
    assert denied.status_code == 403
