from backend.app.core.security import hash_password, verify_password


def test_argon2_password_hashing():
    stored = hash_password("ExtremelyStrongPassword!42")
    assert stored != "ExtremelyStrongPassword!42"
    assert verify_password("ExtremelyStrongPassword!42", stored)
    assert not verify_password("incorrect-password", stored)


def test_register_login_and_me(client):
    created = client.post(
        "/api/v1/auth/register",
        json={"email": "user@example.com", "full_name": "Analyst One", "password": "StrongPassword!123"},
    )
    assert created.status_code == 201
    assert created.json()["role"] == "User"

    duplicate = client.post(
        "/api/v1/auth/register",
        json={"email": "user@example.com", "full_name": "Analyst One", "password": "StrongPassword!123"},
    )
    assert duplicate.status_code == 409

    login = client.post("/api/v1/auth/login", json={"email": "user@example.com", "password": "StrongPassword!123"})
    assert login.status_code == 200
    token = login.json()["access_token"]
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "user@example.com"


def test_invalid_login_is_rejected(client):
    response = client.post("/api/v1/auth/login", json={"email": "missing@example.com", "password": "wrong"})
    assert response.status_code == 401
